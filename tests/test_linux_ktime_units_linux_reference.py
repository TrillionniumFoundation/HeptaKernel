#!/usr/bin/env python3
"""Compile the exact selected Linux ktime leaves and observe every original input."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes
import hashlib
import json
from pathlib import Path
import platform
import shutil
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_ktime_units_native_cases as adapter
import linux_ktime_units_v1_reference as reference
from test_linux_calendar64_linux_reference import identity, require, run_command, save

LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LOCK = "compatibility/native-linux-ktime-units-v1-linux-source-lock.json"
LOCKED_ROOT = "tests/linux_reference/ktime_units_locked/"
PARTS = (
    ("__s64", "include/uapi/asm-generic/int-ll64.h", 627, 49, "9d3696694313e285900525f399d4ceae63ba3893f97fd57ae4f0f0a5cafaf8e5"),
    ("s64", "include/asm-generic/int-ll64.h", 400, 18, "fac471afbd29ec19ead9e1983fdbdf1bdbe04bca7849151565b07d159b6536c8"),
    ("ktime_t", "include/linux/types.h", 2775, 20, "6fa2c3f503499498ddd39d80711482e7c689e251e1f43b710537546f1756dcce"),
    ("NSEC_PER_USEC", "include/vdso/time64.h", 197, 27, "1ea701c97da66e715dcd7ae4f60d2764292bf9f5878ac38bf0729ebe50ccb0b5"),
    ("NSEC_PER_MSEC", "include/vdso/time64.h", 225, 30, "1c178d51c75988b5dd3236db4b94b1a4e61e21387dc301ada364770dc50aa2d8"),
    ("ktime_divns", "include/linux/ktime.h", 3541, 201, "4db703588fd2a1fade66ca863a946b88aa53173910f199c9df6e4dfb36d457ef"),
    ("ktime_to_us", "include/linux/ktime.h", 3751, 91, "825cacdffe70433a0bb1d7da1ea078794f3ed868897d1af30b885e0d79df5cb9"),
    ("ktime_to_ms", "include/linux/ktime.h", 3844, 91, "70bcc2e7d53d3882801c2d994f9bad1f0bc8e9c672a725c3c6d2d61525c5c563"),
)
PRELUDE = rb'''#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* The two exact wrappers use locked positive divisors. This local observation
 * guard aborts on a true warning condition; it does not model Linux warnings. */
#define WARN_ON(condition) do { if (condition) abort(); } while (0)
'''
RUNNER = rb'''
_Static_assert(CHAR_BIT == 8 && sizeof(int) == 4, "selected integer widths");
_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8, "x86-64 LP64");
_Static_assert(sizeof(ktime_t) == 8, "signed64 ktime");
_Static_assert(_Generic((ktime_t)0, signed long long: 1, default: 0), "exact ktime type");
_Static_assert(LLONG_MIN == (-INT64_MAX - 1) && LLONG_MAX == INT64_MAX, "signed64 ranges");
_Static_assert(NSEC_PER_USEC == 1000 && NSEC_PER_MSEC == 1000000, "locked divisors");
_Static_assert(_Generic(NSEC_PER_USEC, long: 1, default: 0), "locked constant type");
_Static_assert((-1001LL / 1000LL) == -1 && (-999LL / 1000LL) == 0, "toward-zero division");
int main(void)
{
    size_t returned = 0;
    for (;;) {
        size_t index;
        unsigned operation;
        uint64_t raw;
        int count = scanf("%zu %u %" SCNu64, &index, &operation, &raw);
        if (count == EOF) break;
        if (count != 3 || index != returned || operation > 1) return 2;
        ktime_t value;
        memcpy(&value, &raw, sizeof(value));
        if ((uint64_t)value != raw) return 3;
        fprintf(stderr, "reference-attempt %zu %u\n", index, operation);
        fflush(stderr);
        s64 result = operation == 0 ? ktime_to_us(value) : ktime_to_ms(value);
        printf("%zu %u %" PRIu64 " %" PRId64 " %" PRId64 " %" PRIu64 "\n",
               index, operation, raw, (int64_t)value, (int64_t)result, (uint64_t)result);
        fflush(stdout);
        ++returned;
    }
    fprintf(stderr, "reference-returned %zu\n", returned);
    return ferror(stdin) || ferror(stdout) || ferror(stderr) ? 4 : 0;
}
'''


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def source_inputs():
    lock = json.loads((ROOT / LOCK).read_bytes())
    require(lock["repository"] == "torvalds/linux" and lock["commit"] == LINUX_COMMIT, "wrong source lock")
    require(len(lock["files"]) == 9, "wrong locked source count")
    rows = {LOCK: identity(ROOT / LOCK)}
    for row in lock["files"]:
        name = row["path"]
        require(row["local_path"] == name and name.startswith(LOCKED_ROOT), "wrong source path")
        path = ROOT / name
        require(path.resolve() == path and path.is_file() and not path.is_symlink(), "nonregular source")
        raw = path.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require((len(raw), digest(raw), blob, stat.S_IMODE(path.stat().st_mode)) ==
                (row["bytes"], row["sha256"], row["git_blob"], row["mode"]), "changed locked Linux file")
        rows[name] = identity(path)
    for name in ("linux_ktime_units_v1_reference.py", "linux_ktime_units_v1_cases.py",
                 "linux_ktime_units_native_cases.py", "test_linux_ktime_units_linux_reference.py",
                 "test_linux_calendar64_linux_reference.py", "linux_calendar64_values_v1_cases.py",
                 "linux_calendar64_values_v1_reference.py"):
        rows["tests/" + name] = identity(ROOT / "tests" / name)
    return rows


def emit_source(output, report):
    parts, records = [], []
    for name, filename, offset, count, expected in PARTS:
        raw = (ROOT / LOCKED_ROOT / filename).read_bytes()[offset:offset + count]
        require(len(raw) == count and digest(raw) == expected, "exact Linux bytes changed: " + name)
        (output / (name + ".exact.c")).write_bytes(raw)
        parts.append(raw)
        records.append(dict(name=name, source=LOCKED_ROOT + filename, offset=offset, bytes=count, sha256=expected))
    header = (ROOT / LOCKED_ROOT / "include/linux/ktime.h").read_bytes()
    start = header.index(b"#else /* BITS_PER_LONG < 64 */")
    require(start < 3541 < 3541 + 201 <= header.index(b"#endif", start), "wrong Linux word-size branch")
    report["exact_linux_parts"] = records
    path = output / "reference.c"
    path.write_bytes(PRELUDE + b"\n".join(parts) + b"\n" + RUNNER)
    report["generated_c_source"] = identity(path)
    return path


def verify_observations(output, corpus, process, report):
    observed = process.stdout.splitlines()
    report["attempted_reference_calls"] = sum(line.startswith(b"reference-attempt ") for line in process.stderr.splitlines())
    report["returned_reference_calls"] = len(observed)
    require(process.returncode == 0 and len(observed) == len(corpus), "reference process or case count failed")
    stderr = b"".join(f"reference-attempt {i} {adapter.EXPORTS.index(case['entry'])}\n".encode()
                       for i, case in enumerate(corpus)) + f"reference-returned {len(corpus)}\n".encode()
    require(process.stderr == stderr, "unexpected stderr or UBSan diagnostic")
    with (output / "observations.jsonl").open("w") as stream:
        for index, (case, line) in enumerate(zip(corpus, observed, strict=True)):
            values = tuple(map(int, line.split()))
            expected, _ = adapter.expected(case)
            wanted = (index, adapter.EXPORTS.index(case["entry"]), case["args"][0],
                      reference.decode(case["args"][0]), reference.decode(expected), expected)
            stream.write(json.dumps(dict(id=case["id"], expected=wanted, observed=values), sort_keys=True) + "\n")
            stream.flush()
            require(values == wanted, "original-C mismatch: " + case["id"])
            report["matched_reference_calls"] += 1


def run(output, compiler_name="cc"):
    require(output.is_absolute() and output.resolve() == output and not output.is_relative_to(ROOT), "fresh absolute output required")
    require(platform.machine() == "x86_64" and sys.platform == "linux" and sys.byteorder == "little" and
            ctypes.sizeof(ctypes.c_long) == 8, "x86-64 Linux LP64 required")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    (output / "tmp").mkdir()
    report = dict(schema="heptakernel.linux-ktime-units-compiled-reference.v1", status="FAIL", output=str(output),
                  linux_commit=LINUX_COMMIT, commands=[], attempted_reference_calls=0, returned_reference_calls=0,
                  matched_reference_calls=0, reference_compiler_processes=0, reference_runner_processes=0,
                  new_hia_compiles=0, new_hia_subject_calls=0, guest_runs=0, full_linux_acceptance="HOLD",
                  scope="exact selected Linux function/typedef/constant bytes; positive-constant wrappers only",
                  warning_guard="local abort on WARN_ON true; unreachable for the two locked positive divisors")
    try:
        inputs = source_inputs()
        report["source_inputs"] = inputs
        for name, row in inputs.items():
            saved = output / "inputs" / name
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes((ROOT / name).read_bytes()); saved.chmod(row["mode"])
        source = emit_source(output, report)
        location = shutil.which(compiler_name, path="/usr/bin:/bin")
        require(location is not None, "C compiler unavailable")
        compiler = Path(location).resolve()
        report["compiler"] = identity(compiler)
        for name, option in (("compiler-version", "--version"), ("compiler-target", "-dumpmachine")):
            require(run_command(output, name, [str(compiler), option], report).returncode == 0, "compiler identity failed")
        executable = output / "reference"
        argv = [str(compiler), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=undefined",
                "-fno-sanitize-recover=all", str(source), "-o", str(executable)]
        report["reference_compiler_processes"] += 1
        require(run_command(output, "compile", argv, report).returncode == 0, "original-C compilation failed")
        report["executable"] = identity(executable)
        corpus = list(adapter.selected_cases())
        require(len(corpus) == 1922 and len({case["id"] for case in corpus}) == 1922, "original corpus changed")
        report["corpus"] = adapter.corpus_summary(); save(output / "cases.json", corpus)
        data = b"".join(f"{i} {adapter.EXPORTS.index(row['entry'])} {row['args'][0]}\n".encode() for i, row in enumerate(corpus))
        report["reference_runner_processes"] += 1
        verify_observations(output, corpus, run_command(output, "execute", [str(executable)], report, input_bytes=data), report)
        require(source_inputs() == inputs, "reference inputs changed during execution")
        for name, row in inputs.items():
            saved = output / "inputs" / name
            require(saved.read_bytes() == (ROOT / name).read_bytes() and stat.S_IMODE(saved.stat().st_mode) == row["mode"],
                    "saved source changed")
        for path, expected in ((source, report["generated_c_source"]), (compiler, report["compiler"]), (executable, report["executable"])):
            require(identity(path) == expected, "command input changed")
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error); raise
    finally:
        report["command_exit_counts"] = dict(Counter(str(row["returncode"]) for row in report["commands"]))
        report["artifact_files"] = {p.relative_to(output).as_posix(): identity(p) for p in sorted(output.rglob("*"))
                                    if p.is_file() and p.name != "report.json"}
        save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True); parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize, "run with -I -S -B")
    result = run(args.output, args.cc)
    print(json.dumps({key: result[key] for key in ("status", "matched_reference_calls", "reference_compiler_processes",
        "reference_runner_processes", "new_hia_compiles", "new_hia_subject_calls")}, sort_keys=True))


if __name__ == "__main__":
    main()
