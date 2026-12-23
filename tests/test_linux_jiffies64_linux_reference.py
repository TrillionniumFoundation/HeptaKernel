"""Compile exact pinned Linux jiffies64 macros and observe every named golden."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_jiffies64_native_cases as adapter
import linux_jiffies64_v1_cases as original_cases
import linux_jiffies64_v1_reference as reference

LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LOCK = "compatibility/native-linux-jiffies64-v1-linux-source-lock.json"
LOCKED_ROOT = "tests/linux_reference/jiffies64_locked/"
LOCKED_FILES = {
    "include/linux/jiffies.h": (21834, "71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650", "bbd57061802cd090ee65a1458cda4dbf82058c90"),
    "include/linux/typecheck.h": (782, "a456610ba55e62234f7c830d6017d3bd17b3c97397b9e5eb009b758da13aa878", "46b15e2aaefb4e7a4d21c8797ec4d1578998981c"),
    "include/uapi/asm-generic/int-ll64.h": (879, "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc", "1ed06964257c384b9a8cb0df90a650d043f8f232"),
}
MACRO_PINS = {
    "time_after64": (6063, 110, "9645236b60f5239da89dc9fa7e1f3c357a686c5007277673cc70bddaf13ee66e"),
    "time_before64": (6472, 45, "da4860639a084a10ed7b15a80f40051922c598a7197034d31462439f39d766b7"),
    "time_after_eq64": (6847, 114, "a5f9e354b4977542fa3ea4ba3d1db7462ceceef99de49ad9a8066c4878bf6b51"),
    "time_before_eq64": (7293, 51, "bf341a3855d3b5c1b72878b8e002e9f4f0015c088c19fa35ac825a2cc0155964"),
    "time_in_range64": (7567, 90, "ed9cd3134ca365a3c54fd9472ce4f821939466584f26bb58e5abda9fc92ed71c"),
    "typecheck": (236, 113, "5fc125ab18aa264e21ee79c1ce3de89134daa6f120436950643e21ab5c10789d"),
}
TYPE_PINS = {
    "__s64": (627, 50, "3c1ee01ae97aed660202832898833e95f1d6eebf626b0bd10481aee2a34c3f59"),
    "__u64": (677, 48, "52b4ac05d2051b9bdad279741fece1b8d871d84f691437eaa168736b2ef40b33"),
}
MODEL_PINS = {
    "tests/linux_jiffies64_v1_reference.py": "38df1be479a70e02667e7901a02986eeace3f2bb315371e8626d204be53b1fe6",
    "tests/linux_jiffies64_v1_cases.py": "6112493d5db4d16e477d71d09856c3f54809f5b90adfea04fce4ad2a5f06bd09",
    "tests/linux_jiffies64_native_cases.py": "7bcf0f9a66deca3393613db876caf89ce7bd6608761fd3a6e7209f818d8d0846",
}
ORIGINAL_CORPUS_SHA256 = "2ca75378a13cc20b696edecc33f7b859f607248503e5e2af4e500436bad745fd"
PRELUDE = rb"""#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#ifndef __GNUC__
#error GNU typeof and statement expressions required by the exact typecheck macro
#endif
"""
ASSERTIONS = rb"""
_Static_assert(CHAR_BIT == 8, "eight-bit bytes required");
_Static_assert(sizeof(int) == 4 && sizeof(unsigned int) == 4, "32-bit int required");
_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8, "LP64 required");
_Static_assert(sizeof(__u64) == 8 && sizeof(__s64) == 8, "64-bit Linux types required");
_Static_assert(_Generic((__u64)0, unsigned long long: 1, default: 0), "exact __u64 type required");
_Static_assert(_Generic((__s64)0, signed long long: 1, default: 0), "exact __s64 type required");
_Static_assert(ULLONG_MAX == UINT64_MAX && LLONG_MAX == INT64_MAX, "64-bit integer ranges required");
_Static_assert(LLONG_MIN == (-INT64_MAX - 1) && INT_MIN == (-2147483647 - 1), "two's-complement signed ranges required");
_Static_assert((__u64)-1 == UINT64_MAX && ((__u64)0 - (__u64)1) == UINT64_MAX, "unsigned subtraction must wrap");
_Static_assert((__s64)(((__u64)1 << 63) - 1) == INT64_MAX, "positive signed-cast seam required");
_Static_assert((__s64)((__u64)1 << 63) == INT64_MIN, "negative signed-cast seam required");
_Static_assert((__s64)UINT64_MAX == -1 && (__u64)(__s64)-1 == UINT64_MAX, "full-width cast representation required");
_Static_assert((0 && 7) == 0 && (3 && 7) == 1 && (0 || 7) == 1 && (!7) == 0, "canonical C logical truth required");
_Static_assert(_Generic((1 && 2), int: 1, default: 0), "logical expression must return int");
_Static_assert(_Generic(((__s64)0 < 1), int: 1, default: 0), "comparison must return int");
"""
RUNNER = rb"""
static int observe(unsigned operation, __u64 a, __u64 b, __u64 c)
{
    _Static_assert(_Generic(time_after64(a, b), int: 1, default: 0), "time_after64 result type");
    _Static_assert(_Generic(time_before64(a, b), int: 1, default: 0), "time_before64 result type");
    _Static_assert(_Generic(time_after_eq64(a, b), int: 1, default: 0), "time_after_eq64 result type");
    _Static_assert(_Generic(time_before_eq64(a, b), int: 1, default: 0), "time_before_eq64 result type");
    _Static_assert(_Generic(time_in_range64(a, b, c), int: 1, default: 0), "time_in_range64 result type");
    switch (operation) {
    case 0: return time_after64(a, b);
    case 1: return time_before64(a, b);
    case 2: return time_after_eq64(a, b);
    case 3: return time_before_eq64(a, b);
    case 4: return time_in_range64(a, b, c);
    default: return 2;
    }
}

int main(void)
{
    size_t returned = 0;
    for (;;) {
        size_t index;
        unsigned operation, arity;
        uint64_t raw[3] = {0, 0, 0};
        int count = scanf("%zu %u %u", &index, &operation, &arity);
        if (count == EOF)
            break;
        if (count != 3 || index != returned || operation > 4 || arity != (operation == 4 ? 3U : 2U)) {
            fprintf(stderr, "invalid-header %zu %d\n", returned, count);
            return 2;
        }
        for (unsigned position = 0; position < arity; ++position) {
            if (scanf("%" SCNu64, &raw[position]) != 1) {
                fprintf(stderr, "incomplete-input %zu %u\n", index, position);
                return 2;
            }
        }
        __u64 a = (__u64)raw[0];
        __u64 b = (__u64)raw[1];
        __u64 c = (__u64)raw[2];
        fprintf(stderr, "reference-attempt %zu %u %u\n", index, operation, arity);
        fflush(stderr);
        int value = observe(operation, a, b, c);
        printf("%zu %u %u", index, operation, arity);
        for (unsigned position = 0; position < 3; ++position)
            printf(" %" PRIu64, raw[position]);
        printf(" %" PRIu64 " %" PRIu64 " %" PRIu64, (uint64_t)a, (uint64_t)b, (uint64_t)c);
        printf(" %" PRIu64 " %" PRId64, (uint64_t)(a - b), (int64_t)(__s64)(a - b));
        printf(" %" PRIu64 " %" PRId64, (uint64_t)(b - a), (int64_t)(__s64)(b - a));
        printf(" %" PRIu64 " %" PRId64, (uint64_t)(c - a), (int64_t)(__s64)(c - a));
        printf(" %d\n", value);
        fflush(stdout);
        ++returned;
        if (value != 0 && value != 1)
            return 4;
    }
    fprintf(stderr, "reference-returned %zu\n", returned);
    return ferror(stdin) || ferror(stdout) || ferror(stderr) ? 3 : 0;
}
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": digest(raw),
            "mode": stat.S_IMODE(path.stat().st_mode), "git_blob": git_blob(raw)}


def source_inputs():
    lock = json.loads((ROOT / LOCK).read_bytes())
    require(lock["commit"] == LINUX_COMMIT and lock["repository"] == "torvalds/linux", "Linux source lock changed")
    require(lock["selected_macros"] == list(reference.OPERATIONS), "locked macro selection changed")
    require(lock["read_get_jiffies_64"] is False and lock["read_global_jiffies"] is False, "live clock scope changed")
    require(len(lock["files"]) == len(LOCKED_FILES), "locked header inventory changed")
    result = {LOCK: identity(ROOT / LOCK)}
    seen = set()
    for row in lock["files"]:
        name = row["path"]
        require(name in LOCKED_FILES and name not in seen, "unknown or duplicate locked header")
        seen.add(name)
        size, sha256, blob = LOCKED_FILES[name]
        relative = LOCKED_ROOT + name
        require((row["bytes"], row["sha256"], row["git_blob"], row["local_path"]) ==
                (size, sha256, blob, relative), "locked header identity changed: " + name)
        actual = identity(ROOT / relative)
        require((actual["bytes"], actual["sha256"], actual["git_blob"]) == (size, sha256, blob),
                "complete original header changed: " + name)
        result[relative] = actual
    for relative, sha256 in MODEL_PINS.items():
        result[relative] = identity(ROOT / relative)
        require(result[relative]["sha256"] == sha256, "independent model or adapter changed: " + relative)
    for relative in ("tests/test_linux_jiffies64_linux_reference.py", "tests/test_linux_jiffies64_native_models.py",
                     "compatibility/native-linux-jiffies64-v1-abi.json"):
        result[relative] = identity(ROOT / relative)
    return result


def exact_macro(original, name):
    matches = list(re.finditer(rb"^#define[ \t]+" + re.escape(name.encode()) + rb"\(", original, re.M))
    require(len(matches) == 1, "original macro is not unique: " + name)
    start = matches[0].start()
    end = original.index(b"\n", start) + 1
    while original[end - 2:end] == b"\\\n":
        end = original.index(b"\n", end) + 1
    raw = original[start:end]
    require((start, len(raw), digest(raw)) == MACRO_PINS[name], "original macro bytes changed: " + name)
    return raw, {"offset": start, "bytes": len(raw), "sha256": digest(raw), "git_blob": git_blob(raw),
                 "start_line": original[:start].count(b"\n") + 1,
                 "end_line": original[:end].count(b"\n")}


def emit_source(output, report):
    parts = [PRELUDE]
    definitions = {}
    directory = output / "original-definitions"
    directory.mkdir()
    type_header = (output / "inputs" / LOCKED_ROOT / "include/uapi/asm-generic/int-ll64.h").read_bytes()
    for name, (offset, size, sha256) in TYPE_PINS.items():
        lines = [line for line in type_header.splitlines(keepends=True)
                 if line.startswith(b"__extension__ typedef ") and line.endswith(b" " + name.encode() + b";\n")]
        require(len(lines) == 1, "GNU Linux typedef is not unique: " + name)
        raw = lines[0]
        require((type_header.index(raw), len(raw), digest(raw)) == (offset, size, sha256), "original typedef changed: " + name)
        (directory / (name + ".h")).write_bytes(raw)
        parts.append(raw)
        definitions[name] = {"upstream_path": "include/uapi/asm-generic/int-ll64.h", "offset": offset,
                             "bytes": size, "sha256": sha256, "git_blob": git_blob(raw)}
    parts.append(ASSERTIONS)
    for name in ("typecheck", *reference.OPERATIONS):
        upstream = "include/linux/typecheck.h" if name == "typecheck" else "include/linux/jiffies.h"
        original = (output / "inputs" / LOCKED_ROOT / upstream).read_bytes()
        raw, row = exact_macro(original, name)
        (directory / (name + ".h")).write_bytes(raw)
        parts.append(raw)
        definitions[name] = {"upstream_path": upstream, **row}
    parts.append(RUNNER)
    source = output / "reference.c"
    source.write_bytes(b"\n".join(parts))
    for name, row in definitions.items():
        raw = (directory / (name + ".h")).read_bytes()
        require(source.read_bytes().count(raw) == 1, "emitted source changed original definition: " + name)
        row["generated_c_offset"] = source.read_bytes().index(raw)
    report["exact_original_definitions"] = definitions
    report["generated_c_source"] = identity(source)
    return source


def run_command(output, name, argv, report, input_bytes=b"", timeout=60):
    directory = output / "commands" / name
    directory.mkdir(parents=True, exist_ok=False)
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
    save(directory / "exit.json", row)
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


def verify_observations(output, originals, corpus, process, report):
    rows = process.stdout.splitlines()
    attempts = [line for line in process.stderr.splitlines() if line.startswith(b"reference-attempt ")]
    report["attempted_reference_calls"] = len(attempts)
    report["returned_reference_calls"] = len(rows)
    require(process.returncode == 0, "compiled C runner failed; command logs retained")
    require(len(rows) == len(corpus), "compiled C result count differs from original case count")
    expected_stderr = b"".join(f"reference-attempt {index} {reference.OPERATIONS.index(original['operation'])} {len(case['args'])}\n".encode()
                               for index, (original, case) in enumerate(zip(originals, corpus)))
    expected_stderr += f"reference-returned {len(corpus)}\n".encode()
    require(process.stderr == expected_stderr, "unexpected C attempt sequence or UBSan diagnostic")
    seen = set()
    antipodal = {}
    counts = {operation: {"attempted": 0, "returned": 0, "matched": 0, "true": 0, "false": 0}
              for operation in reference.OPERATIONS}
    with (output / "observations.jsonl").open("w") as stream:
        for index, (original, case, line) in enumerate(zip(originals, corpus, rows)):
            values = [int(word) for word in line.split()]
            require(len(values) == 16, "malformed C observation")
            operation = original["operation"]
            arity = len(case["args"])
            require(values[:3] == [index, reference.OPERATIONS.index(operation), arity], "C case dispatch changed")
            raw_words, converted = tuple(values[3:6]), tuple(values[6:9])
            differences = tuple(values[9:15])
            actual = values[15]
            original_args = tuple(original["arguments"])
            expected_truth = reference.evaluate(operation, *original_args)
            expected_value = int(expected_truth)
            adapter_value, unchanged = adapter.expected(case)
            observation = {"index": index, "id": case["id"], "operation": operation, "entry": case["entry"],
                           "category": original["category"], "args": case["args"], "c_input_words": raw_words[:arity],
                           "c_u64_words": converted[:arity], "pair_runner_padding": list(raw_words[arity:]),
                           "c_unsigned_differences": differences[::2], "c_signed_differences": differences[1::2],
                           "c_integer_result": actual, "expected_integer_result": expected_value,
                           "original_boolean_golden": original["expected"], "output_index": None}
            stream.write(json.dumps(observation, sort_keys=True) + "\n")
            stream.flush()
            require(case["id"] == original["name"] and case["id"] not in seen, "case identity changed or repeated")
            seen.add(case["id"])
            require(raw_words[:arity] == converted[:arity] == case["args"] == original_args == unchanged,
                    "complete original u64 arguments changed: " + case["id"])
            require(raw_words[arity:] == converted[arity:] == (0,) * (3 - arity), "pair padding changed")
            require(type(original["expected"]) is bool and original["expected"] is expected_truth,
                    "original golden differs from its independent reference")
            require(type(adapter_value) is int and adapter_value == expected_value, "adapter changed reference result")
            require(actual in (0, 1) and actual == expected_value, "original C macro differs from independent reference: " + case["id"])
            a, b, c = converted
            deltas = ((a - b) % reference.MODULUS, (b - a) % reference.MODULUS, (c - a) % reference.MODULUS)
            require(tuple(differences[::2]) == deltas, "C unsigned subtraction did not preserve full width")
            require(tuple(differences[1::2]) == tuple(ctypes.c_int64(value).value for value in deltas),
                    "C signed64 cast differs from independent host cast")
            report["matched_reference_calls"] += 1
            report["full_u64_input_words_checked"] += arity
            report["signed_cast_observations_checked"] += 3
            count = counts[operation]
            for field in ("attempted", "returned", "matched"):
                count[field] += 1
            count["true" if actual else "false"] += 1
            if original["category"] == "exact-half-period":
                require((a - b) % reference.MODULUS == reference.HALF, "antipodal fixture changed")
                antipodal.setdefault((a, b), {})[operation] = actual
            if operation == "time_in_range64":
                span = (c - b) % reference.MODULUS
                field = "bounded_forward_range_cases" if span < reference.HALF else "antipodal_or_long_range_cases"
                report[field] += 1
    require(len(seen) == 7488, "not all original named goldens were observed")
    require(len(antipodal) == 16 and all(tuple(group[operation] for operation in reference.OPERATIONS[:4]) == (1, 1, 0, 0)
                                      for group in antipodal.values()), "exact-half-period truth values changed")
    report["operations"] = counts
    report["named_antipodal_cases"] = sum(len(group) for group in antipodal.values())
    report["antipodal_argument_pairs"] = len(antipodal)
    report["antipodal_observed_strict"] = [1, 1]
    report["antipodal_observed_inclusive"] = [0, 0]


def run(output, compiler_name="cc"):
    require(output.is_absolute() and output.resolve() == output and not output.is_relative_to(ROOT),
            "output must be an absolute resolved fresh path outside the checkout")
    require(platform.machine() == "x86_64" and sys.platform == "linux" and sys.byteorder == "little",
            "this original-C reference requires x86-64 Linux")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    (output / "tmp").mkdir()
    report = {"schema": "heptakernel.linux-jiffies64-compiled-reference.v1", "status": "FAIL",
              "output": str(output), "linux_commit": LINUX_COMMIT, "argv": sys.orig_argv,
              "launch_cwd": str(Path.cwd()), "commands": [], "attempted_reference_calls": 0,
              "returned_reference_calls": 0, "matched_reference_calls": 0, "full_u64_input_words_checked": 0,
              "signed_cast_observations_checked": 0, "bounded_forward_range_cases": 0,
              "antipodal_or_long_range_cases": 0, "c_compiler_driver_calls": 0, "c_runner_processes": 0,
              "hia_compiler_calls": 0, "hia_subject_calls": 0, "guest_runs": 0, "live_clock_reads": 0,
              "kernel_syscall_qualification": 0, "full_linux_acceptance": "HOLD",
              "scope": "exact GNU Linux scalar macros on all 7488 original named supplied-value goldens",
              "type_environment": "exact GNU __s64/__u64 typedef bytes; original typecheck; independently asserted LP64",
              "result_observation": "original C int, checked as canonical 0/1 without result masking"}
    try:
        inputs = source_inputs()
        report["source_inputs"] = inputs
        report["python"] = identity(Path(sys.executable))
        for relative, row in inputs.items():
            destination = output / "inputs" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / relative).read_bytes())
            destination.chmod(row["mode"])
        originals = original_cases.cases()
        corpus = list(adapter.selected_cases())
        canonical = json.dumps(originals, sort_keys=True, separators=(",", ":")).encode()
        require(digest(canonical) == ORIGINAL_CORPUS_SHA256, "original named corpus changed")
        require(len(originals) == len(corpus) == 7488, "original corpus count changed")
        require([case["id"] for case in corpus] == [row["name"] for row in originals], "original named corpus order changed")
        require(len({case["id"] for case in corpus}) == 7488, "original case IDs are not unique")
        report["original_corpus_sha256"] = digest(canonical)
        report["corpus"] = adapter.corpus_summary()
        save(output / "original-cases.json", originals)
        save(output / "native-cases.json", corpus)
        save(output / "corpus-summary.json", report["corpus"])
        source = emit_source(output, report)
        compiler_location = shutil.which(compiler_name, path="/usr/bin:/bin")
        require(compiler_location is not None, "requested C compiler was not found")
        compiler = Path(compiler_location).resolve()
        report["c_compiler"] = identity(compiler)
        for name, flag in (("compiler-version", "--version"), ("compiler-target", "-dumpmachine")):
            process = run_command(output, name, [str(compiler), flag], report)
            require(process.returncode == 0, "C compiler identity command failed")
        executable = output / "reference"
        command = [str(compiler), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-fsanitize=undefined", "-fno-sanitize-recover=all", str(source), "-o", str(executable)]
        report["c_compiler_driver_calls"] += 1
        process = run_command(output, "compile", command, report)
        require(process.returncode == 0, "original C macro compilation failed; command logs retained")
        report["executable"] = identity(executable)
        input_bytes = b"".join((" ".join(str(word) for word in
                                        (index, reference.OPERATIONS.index(original["operation"]),
                                         len(case["args"]), *case["args"])) + "\n").encode()
                               for index, (original, case) in enumerate(zip(originals, corpus)))
        (output / "vectors.txt").write_bytes(input_bytes)
        report["c_runner_processes"] += 1
        process = run_command(output, "execute", [str(executable)], report, input_bytes=input_bytes)
        verify_observations(output, originals, corpus, process, report)
        require(source_inputs() == inputs, "frozen source inputs changed during reference qualification")
        for relative, row in inputs.items():
            saved = output / "inputs" / relative
            require(saved.read_bytes() == (ROOT / relative).read_bytes(), "saved input bytes changed: " + relative)
            require(stat.S_IMODE(saved.stat().st_mode) == row["mode"], "saved input mode changed: " + relative)
        for path, expected in ((compiler, report["c_compiler"]), (executable, report["executable"]),
                               (source, report["generated_c_source"])):
            require(identity(path) == expected, "reference command input or executable changed: " + str(path))
        report["protected_inputs_unchanged"] = True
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
            "run this original-C reference with python3 -I -S -B")
    result = run(options.output, options.cc)
    fields = ("status", "attempted_reference_calls", "returned_reference_calls", "matched_reference_calls",
              "c_compiler_driver_calls", "c_runner_processes", "hia_compiler_calls", "hia_subject_calls", "guest_runs")
    print(json.dumps({field: result[field] for field in fields}, sort_keys=True))


if __name__ == "__main__":
    main()
