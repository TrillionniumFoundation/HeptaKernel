#!/usr/bin/env python3
"""Run the exact pinned Linux predicate bodies separately from HIA execution."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes
import hashlib
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Reference qualification requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_time64_predicates_v1_cases as cases
import linux_time64_predicates_v1_reference as reference

HEADER = ROOT / "tests/linux_reference/time64_locked/include/linux/time64.h"
HEADER_SHA256 = "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1"
FUNCTIONS = {
    "timespec64_equal": "static inline int timespec64_equal(",
    "timespec64_is_epoch": "static inline bool timespec64_is_epoch(",
}
PRELUDE = """#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
struct timespec64 { int64_t tv_sec; long tv_nsec; };
_Static_assert(sizeof(long) == 8, "LP64 required");
_Static_assert(sizeof(struct timespec64) == 16, "timespec64 size");
_Static_assert(offsetof(struct timespec64, tv_nsec) == 8, "timespec64 layout");
"""
WRAPPERS = """
uint64_t observe_equal(int64_t ls, int64_t ln, int64_t rs, int64_t rn)
{
    struct timespec64 lhs = {ls, ln}, rhs = {rs, rn};
    return timespec64_equal(&lhs, &rhs);
}
uint64_t observe_is_epoch(int64_t seconds, int64_t nanoseconds)
{
    struct timespec64 value = {seconds, nanoseconds};
    return timespec64_is_epoch(&value);
}
"""


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "mode": stat.S_IMODE(path.stat().st_mode)}


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def extract_body(source, name):
    signature = FUNCTIONS[name]
    assert source.count(signature) == 1
    start = source.index(signature)
    end = source.index("\n}\n", start) + 3
    body = source[start:end]
    assert body.startswith(signature) and body.endswith("\n}\n")
    assert body.count("{") == body.count("}") == 1
    return body


def run(output):
    output = Path(output)
    assert output.is_absolute() and output.resolve() == output
    assert not output.is_relative_to(ROOT)
    assert sys.byteorder == "little" and ctypes.sizeof(ctypes.c_long) == 8
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {"schema": "heptakernel.linux-time64-predicates-compiled-reference.v1",
              "status": "FAIL", "output": str(output), "attempted_reference_calls": 0,
              "returned_reference_calls": 0, "new_hia_compiles": 0,
              "new_hia_subject_calls": 0, "live_linux_syscalls": 0,
              "full_linux_acceptance": "HOLD"}
    try:
        assert len(HEADER.read_bytes()) == 4793
        assert hashlib.sha256(HEADER.read_bytes()).hexdigest() == HEADER_SHA256
        paths = [Path(__file__).resolve(), HEADER, Path(cases.__file__), Path(reference.__file__)]
        inputs = {path.relative_to(ROOT).as_posix(): identity(path) for path in paths}
        report["source_inputs"] = inputs
        for name, row in inputs.items():
            saved = output / "inputs" / name
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes((ROOT / name).read_bytes())
            saved.chmod(row["mode"])
        bodies = {name: extract_body(HEADER.read_text(), name) for name in FUNCTIONS}
        report["exact_linux_bodies"] = {
            name: {"bytes": len(body.encode()), "sha256": hashlib.sha256(body.encode()).hexdigest()}
            for name, body in bodies.items()}
        source = output / "reference.c"
        source.write_text(PRELUDE + "\n".join(bodies.values()) + WRAPPERS)
        compiler = Path(shutil.which("cc") or "").resolve()
        assert compiler.is_file()
        report["compiler"] = identity(compiler)
        library = output / "reference.so"
        command = [str(compiler), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-shared", "-fPIC", str(source), "-o", str(library)]
        process = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        (output / "compile.stdout").write_bytes(process.stdout)
        (output / "compile.stderr").write_bytes(process.stderr)
        save(output / "compile.json", {"argv": command, "cwd": str(Path.cwd()),
                                      "stdin": "DEVNULL", "returncode": process.returncode})
        assert process.returncode == 0, process.stderr.decode(errors="replace")
        report["reference_compiler_processes"] = 1
        report["library"] = identity(library)
        loaded = ctypes.CDLL(str(library))
        functions = {reference.EQUAL: loaded.observe_equal, reference.IS_EPOCH: loaded.observe_is_epoch}
        for entry, function in functions.items():
            function.argtypes = [ctypes.c_int64] * (4 if entry == reference.EQUAL else 2)
            function.restype = ctypes.c_uint64
        report["reference_library_loads"] = 1
        counts, skipped = Counter(), 0
        with (output / "observations.jsonl").open("w") as stream:
            for case in cases.selected_cases():
                expected, after = cases.expected(case)
                if expected == reference.EINVAL:
                    assert any(len(value) != 16 for value in case["args"])
                    skipped += 1
                    continue
                arguments = [word for value in case["args"] for word in struct.unpack("<qq", bytes(value))]
                report["attempted_reference_calls"] += 1
                observed = int(functions[case["entry"]](*arguments))
                report["returned_reference_calls"] += 1
                row = {"id": case["id"], "entry": case["entry"], "signed_arguments": arguments,
                       "input_hex": [bytes(value).hex() for value in case["args"]],
                       "result": observed, "expected": expected}
                stream.write(json.dumps(row, sort_keys=True) + "\n")
                stream.flush()
                assert observed == expected, row
                assert tuple(bytes(value) for value in after) == tuple(bytes(value) for value in case["args"])
                counts[case["entry"]] += 1
        assert set(counts) == set(reference.EXPORTS)
        report["calls_by_export"] = dict(counts)
        report["shape_cases_excluded_from_linux_reference"] = skipped
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            saved = output / "inputs" / name
            assert saved.read_bytes() == (ROOT / name).read_bytes()
            assert stat.S_IMODE(saved.stat().st_mode) == row["mode"]
        assert identity(compiler) == report["compiler"]
        assert identity(library) == report["library"]
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        report["artifact_files"] = {
            path.relative_to(output).as_posix(): identity(path) for path in sorted(output.rglob("*"))
            if path.is_file() and path.name != "report.json"}
        save(output / "report.json", report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    result = run(parser.parse_args().output)
    print(json.dumps({key: result[key] for key in ("status", "returned_reference_calls",
        "shape_cases_excluded_from_linux_reference", "new_hia_subject_calls", "live_linux_syscalls")}, sort_keys=True))
