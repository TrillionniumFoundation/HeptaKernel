"""Run the exact pinned Linux mktime64 bytes against the independent corpus."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_calendar64_values_v1_cases as cases
import linux_calendar64_values_v1_reference as reference

LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LOCKED_ROOT = "tests/linux_reference/time64_locked/"
LOCKED_FILES = {
    "kernel/time/time.c": (27895, "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e", "079ab34f61db66f9c71eb1ac59c7ee54f40d2839"),
    "include/linux/time64.h": (4793, "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1", "9934331c7b86b7fb981c7aec0494ac2f5e72977e"),
    "include/vdso/time64.h": (426, "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834", "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"),
    "include/uapi/linux/time_types.h": (1292, "45f5bd4a2412fe6c1f1415a1e00e8521ad45f37117ab7dd1e9fafd7f922b224a", "03a0d8aaadca59152e84f4b461759846423b898a"),
}
FUNCTION_OFFSET = 11782
FUNCTION_BYTES = 587
FUNCTION_SHA256 = "07f92223e9f0827604dc57bb751e80ff28dcd4b67426fee71d3869f24755f33d"
TYPEDEF = b"typedef __s64 time64_t;"
TYPEDEF_SHA256 = "452f33ab2c927de0d0d617825f49b500a7d11b84b62cb437e758311b13f05f04"
PRELUDE = b"""#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
typedef signed long long __s64;
_Static_assert(CHAR_BIT == 8, "eight-bit bytes required");
_Static_assert(sizeof(int) == 4 && sizeof(unsigned int) == 4, "32-bit int required");
_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8, "LP64 required");
_Static_assert(sizeof(__s64) == 8 && ((__s64)-1) < 0, "signed64 required");
_Static_assert(INT_MIN == (-2147483647 - 1), "two's-complement int required");
_Static_assert((int)UINT32_MAX == -1, "selected unsigned-to-int conversion required");
_Static_assert((int)UINT32_C(2147483648) == INT_MIN, "signed-cast seam required");
_Static_assert(_Generic(((unsigned int)0 * 365), unsigned int: 1, default: 0), "year product must be unsigned32");
"""
RUNNER = rb"""
int main(void)
{
    uint64_t raw[6];
    size_t index = 0;
    for (;;) {
        int count = scanf("%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
                          &raw[0], &raw[1], &raw[2], &raw[3], &raw[4], &raw[5]);
        if (count == EOF)
            break;
        if (count != 6) {
            fprintf(stderr, "incomplete-input %zu %d\n", index, count);
            return 2;
        }
        unsigned int low[6];
        for (size_t i = 0; i < 6; ++i)
            low[i] = (unsigned int)(uint32_t)raw[i];
        int shifted_month = (int)(low[1] - 2);
        fprintf(stderr, "reference-attempt %zu\n", index);
        fflush(stderr);
        time64_t result = mktime64(low[0], low[1], low[2], low[3], low[4], low[5]);
        printf("%zu", index);
        for (size_t i = 0; i < 6; ++i)
            printf(" %" PRIu64, raw[i]);
        for (size_t i = 0; i < 6; ++i)
            printf(" %u", low[i]);
        printf(" %d %" PRId64 " %" PRIu64 "\n", shifted_month, (int64_t)result, (uint64_t)result);
        fflush(stdout);
        ++index;
    }
    fprintf(stderr, "reference-returned %zu\n", index);
    return ferror(stdin) || ferror(stdout) || ferror(stderr) ? 3 : 0;
}
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": digest(raw),
            "mode": stat.S_IMODE(path.stat().st_mode)}


def source_inputs():
    result = {}
    for relative, (size, sha256, git_blob) in LOCKED_FILES.items():
        path = ROOT / LOCKED_ROOT / relative
        raw = path.read_bytes()
        require(len(raw) == size and digest(raw) == sha256, "pinned Linux source changed: " + relative)
        actual_blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(actual_blob == git_blob, "pinned Linux Git identity changed: " + relative)
        result[LOCKED_ROOT + relative] = identity(path)
        result[LOCKED_ROOT + relative]["git_blob"] = git_blob
    for name in ("linux_calendar64_values_v1_reference.py", "linux_calendar64_values_v1_cases.py",
                 "test_linux_calendar64_values_v1_models.py", "test_linux_calendar64_linux_reference.py"):
        result["tests/" + name] = identity(ROOT / "tests" / name)
    return result


def extract_function(original):
    signature = b"time64_t mktime64("
    require(original.count(signature) == 1, "mktime64 definition is not unique")
    start = original.index(signature)
    end = original.index(b"\nEXPORT_SYMBOL(mktime64);", start)
    body = original[start:end]
    require(start == FUNCTION_OFFSET and len(body) == FUNCTION_BYTES and digest(body) == FUNCTION_SHA256,
            "exact mktime64 byte identity changed")
    return body, {"offset": start, "bytes": len(body), "sha256": digest(body),
                  "start_line": original[:start].count(b"\n") + 1,
                  "end_line": original[:end].count(b"\n") + 1}


def run_command(output, name, argv, report, input_bytes=b"", timeout=60):
    directory = output / "commands" / name
    directory.mkdir(parents=True)
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
                   "TMPDIR": str(output / "tmp"), "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}
    save(directory / "argv.json", argv)
    (directory / "argv.nul").write_bytes(b"\0".join(os.fsencode(arg) for arg in argv) + b"\0")
    (directory / "cwd.txt").write_text(str(output) + "\n")
    save(directory / "environment.json", environment)
    (directory / "stdin.bin").write_bytes(input_bytes)
    row = {"name": name, "argv": argv, "cwd": str(output), "returncode": None,
           "attempted": True, "completed": False}
    report["commands"].append(row)
    stdout, stderr = b"", b""
    try:
        process = subprocess.run(argv, input=input_bytes, cwd=output, env=environment,
                                 capture_output=True, timeout=timeout)
        stdout, stderr = process.stdout, process.stderr
        row.update({"returncode": process.returncode, "completed": True})
    except subprocess.TimeoutExpired as error:
        stdout, stderr = error.stdout or b"", error.stderr or b""
        row["error"] = repr(error)
        raise
    except BaseException as error:
        row["error"] = repr(error)
        raise
    finally:
        (directory / "stdout.bin").write_bytes(stdout)
        (directory / "stderr.bin").write_bytes(stderr)
        save(directory / "exit.json", row)
    return process


def verify_c_observations(output, corpus, process, report):
    attempts = [int(line.split()[1]) for line in process.stderr.splitlines()
                if line.startswith(b"reference-attempt ")]
    rows = process.stdout.splitlines()
    report["attempted_reference_calls"] = len(attempts)
    report["returned_reference_calls"] = len(rows)
    require(process.returncode == 0, "compiled original-C runner failed; retained command stderr")
    require(attempts == list(range(len(corpus))), "C call-attempt sequence differs from the corpus")
    require(len(rows) == len(corpus), "C result count differs from the corpus")
    expected_stderr = b"".join(f"reference-attempt {index}\n".encode() for index in range(len(corpus)))
    expected_stderr += f"reference-returned {len(corpus)}\n".encode()
    require(process.stderr == expected_stderr, "unexpected C stderr or undefined-behavior diagnostic")
    with (output / "observations.jsonl").open("w") as stream:
        for index, (case, line) in enumerate(zip(corpus, rows)):
            values = [int(value) for value in line.split()]
            require(len(values) == 16 and values[0] == index, "malformed C observation")
            raw_words, low_words = tuple(values[1:7]), tuple(values[7:13])
            cast_month, observed_signed, observed_raw = values[13:]
            expected_raw, unchanged = cases.expected(case)
            abi_lows = tuple(ctypes.c_uint32(word).value for word in case["args"])
            abi_cast = ctypes.c_int32(ctypes.c_uint32(case["args"][1]).value - 2).value
            observation = {"id": case["id"], "index": index, "entry": case["entry"],
                           "args": case["args"], "c_raw_args": raw_words, "c_u32_args": low_words,
                           "ctypes_u32_args": abi_lows, "c_signed32_month_after_subtract": cast_month,
                           "ctypes_signed32_month_after_subtract": abi_cast,
                           "c_signed_seconds": observed_signed, "c_raw_result": observed_raw,
                           "expected_raw_result": expected_raw, "output_index": None}
            stream.write(json.dumps(observation, sort_keys=True) + "\n")
            stream.flush()
            require(raw_words == case["args"] == unchanged, "full u64 arguments were changed: " + case["id"])
            require(low_words == abi_lows and cast_month == abi_cast, "independent ABI cast mismatch: " + case["id"])
            require(observed_raw == expected_raw, "original C differs from the integer oracle: " + case["id"])
            require(observed_signed == ctypes.c_int64(expected_raw).value,
                    "signed64 result encoding mismatch: " + case["id"])
            report["matched_reference_calls"] += 1
            report["independent_u32_argument_casts_checked"] += 6
            report["independent_signed32_month_casts_checked"] += 1


def run(output, compiler_name="cc"):
    output = Path(output)
    require(output.is_absolute() and output.resolve() == output, "output must be an absolute resolved path")
    require(not output.is_relative_to(ROOT), "build and report output must be outside the checkout")
    require(platform.machine() == "x86_64" and sys.platform == "linux" and sys.byteorder == "little",
            "this reference qualification is for x86-64 Linux")
    require(ctypes.sizeof(ctypes.c_int) == 4 and ctypes.sizeof(ctypes.c_long) == 8,
            "this reference qualification requires LP64 with a 32-bit int")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    (output / "tmp").mkdir()
    report = {"schema": "heptakernel.linux-calendar64-compiled-reference.v1", "status": "FAIL",
              "output": str(output), "linux_commit": LINUX_COMMIT,
              "attempted_reference_calls": 0, "returned_reference_calls": 0, "matched_reference_calls": 0,
              "independent_u32_argument_casts_checked": 0, "independent_signed32_month_casts_checked": 0,
              "reference_compiler_processes": 0, "reference_runner_processes": 0,
              "new_hia_compiles": 0, "new_hia_subject_calls": 0, "live_linux_syscalls": 0,
              "full_linux_acceptance": "HOLD", "commands": [],
              "type_prelude": "signed long long __s64 plus exact pinned time64_t typedef; LP64 static assertions",
              "scope": "one compiled original-C mktime64 call for each distinct full six-word input"}
    try:
        inputs = source_inputs()
        report["source_inputs"] = inputs
        for relative, row in inputs.items():
            target = output / "inputs" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / relative).read_bytes())
            target.chmod(row["mode"])
        original = (output / "inputs" / LOCKED_ROOT / "kernel/time/time.c").read_bytes()
        header = (output / "inputs" / LOCKED_ROOT / "include/linux/time64.h").read_bytes()
        body, function_identity = extract_function(original)
        require(header.count(TYPEDEF) == 1 and digest(TYPEDEF) == TYPEDEF_SHA256, "time64_t typedef identity changed")
        report["exact_linux_function"] = {"name": "mktime64", "upstream_path": "kernel/time/time.c", **function_identity}
        report["exact_linux_typedef"] = {"offset": header.index(TYPEDEF), "bytes": len(TYPEDEF), "sha256": digest(TYPEDEF)}
        (output / "mktime64.exact.c").write_bytes(body)
        source = output / "reference.c"
        source.write_bytes(PRELUDE + b"\n" + TYPEDEF + b"\n\n" + body + b"\n" + RUNNER)
        require(source.read_bytes().count(body) == 1, "emitted C must contain the exact original function once")
        report["generated_c_source"] = identity(source)
        compiler_location = shutil.which(compiler_name)
        require(compiler_location is not None, "requested C compiler was not found")
        compiler = Path(compiler_location).resolve()
        report["compiler"] = identity(compiler)
        for name, flag in (("compiler-version", "--version"), ("compiler-target", "-dumpmachine")):
            process = run_command(output, name, [str(compiler), flag], report)
            require(process.returncode == 0, "compiler identity command failed")
        executable = output / "reference"
        command = [str(compiler), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
                   "-fsanitize=undefined", "-fno-sanitize-recover=all", str(source), "-o", str(executable)]
        report["reference_compiler_processes"] += 1
        process = run_command(output, "compile", command, report)
        require(process.returncode == 0, "original-C compilation failed; retained command stderr")
        report["executable"] = identity(executable)
        corpus = list(cases.selected_cases())
        require(len(corpus) == len({case["args"] for case in corpus}), "duplicate raw argument vector")
        save(output / "cases.json", corpus)
        save(output / "corpus-summary.json", cases.corpus_summary())
        input_bytes = b"".join((" ".join(str(word) for word in case["args"]) + "\n").encode() for case in corpus)
        (output / "vectors.txt").write_bytes(input_bytes)
        report["corpus"] = cases.corpus_summary()
        report["reference_runner_processes"] += 1
        process = run_command(output, "execute", [str(executable)], report, input_bytes=input_bytes)
        verify_c_observations(output, corpus, process, report)
        require(source_inputs() == inputs, "frozen source inputs changed during qualification")
        for relative, row in inputs.items():
            saved = output / "inputs" / relative
            require(saved.read_bytes() == (ROOT / relative).read_bytes(), "saved input bytes changed: " + relative)
            require(stat.S_IMODE(saved.stat().st_mode) == row["mode"], "saved input mode changed: " + relative)
        require(identity(compiler) == report["compiler"], "compiler binary changed during qualification")
        require(identity(executable) == report["executable"], "reference executable changed during qualification")
        require(identity(source) == report["generated_c_source"], "generated C source changed during qualification")
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        report["command_attempts"] = len(report["commands"])
        report["commands_completed"] = sum(row["completed"] for row in report["commands"])
        report["command_exit_counts"] = dict(Counter(str(row["returncode"]) for row in report["commands"]))
        report["artifact_files"] = {path.relative_to(output).as_posix(): identity(path)
                                    for path in sorted(output.rglob("*")) if path.is_file() and path.name != "report.json"}
        save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    options = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize,
            "run this qualification with python3 -I -S -B")
    result = run(options.output, options.cc)
    keys = ("status", "returned_reference_calls", "matched_reference_calls", "reference_compiler_processes",
            "reference_runner_processes", "new_hia_compiles", "new_hia_subject_calls", "live_linux_syscalls")
    print(json.dumps({key: result[key] for key in keys}, sort_keys=True))


if __name__ == "__main__":
    main()
