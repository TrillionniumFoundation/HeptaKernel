#!/usr/bin/env python3
"""Compare the timeval oracle with two exact pinned Linux helper bodies."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Reference qualification requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_timeval64_values_v1_cases as cases
import linux_timeval64_values_v1_reference as reference

LOCK = ROOT / "compatibility/native-linux-timeval64-values-v1-linux-source-lock.json"
REFERENCE = ROOT / "tests/linux_reference/time64_locked/kernel/time/time.c"
SIGNATURES = {
    "ns_to_timespec64": "struct timespec64 ns_to_timespec64(s64 nsec)",
    "ns_to_kernel_old_timeval": "struct __kernel_old_timeval ns_to_kernel_old_timeval(s64 nsec)",
}
PRELUDE = """#include <stdint.h>
#include <string.h>
typedef int64_t s64;
typedef int32_t s32;
typedef long suseconds_t;
struct timespec64 { int64_t tv_sec; long tv_nsec; };
struct __kernel_old_timeval { long tv_sec; long tv_usec; };
_Static_assert(sizeof(long) == 8, "LP64 required");
_Static_assert(sizeof(struct timespec64) == 16, "timespec64 layout");
_Static_assert(sizeof(struct __kernel_old_timeval) == 16, "old timeval layout");
#define NSEC_PER_SEC 1000000000L
#define likely(value) (value)
static uint64_t div_u64_rem(uint64_t value, uint32_t divisor, int32_t *remainder)
{
    *remainder = (int32_t)(value % divisor);
    return value / divisor;
}
"""
WRAPPER = """
void observe_old_timeval(uint64_t raw, unsigned char *output)
{
    s64 input;
    memcpy(&input, &raw, sizeof(input));
    struct __kernel_old_timeval value = ns_to_kernel_old_timeval(input);
    memcpy(output, &value, sizeof(value));
}
"""


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "mode": stat.S_IMODE(path.stat().st_mode)}


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def source_inputs():
    lock = json.loads(LOCK.read_bytes())
    assert lock["commit"] == "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
    paths = {Path(__file__).resolve(), LOCK, Path(cases.__file__), Path(reference.__file__)}
    for relative, row in lock["files"].items():
        path = ROOT / relative
        raw = path.read_bytes()
        assert len(raw) == row["bytes"]
        assert hashlib.sha256(raw).hexdigest() == row["sha256"]
        paths.add(path)
    return {path.relative_to(ROOT).as_posix(): identity(path) for path in sorted(paths)}


def extract_body(source, name):
    signature = SIGNATURES[name]
    assert source.count(signature) == 1
    start = source.index(signature)
    end = source.index("\nEXPORT_SYMBOL(" + name + ");", start)
    body = source[start:end]
    assert body.startswith(signature + "\n{") and body.endswith("\n}")
    return body + "\n"


def run(output):
    output = Path(output)
    assert output.is_absolute() and output.resolve() == output
    assert not output.is_relative_to(ROOT)
    assert sys.byteorder == "little" and ctypes.sizeof(ctypes.c_long) == 8
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {"schema": "heptakernel.linux-timeval64-compiled-reference.v1",
              "status": "FAIL", "output": str(output), "attempted_reference_calls": 0,
              "returned_reference_calls": 0, "new_hia_compiles": 0,
              "new_hia_subject_calls": 0, "live_linux_syscalls": 0,
              "full_linux_acceptance": "HOLD"}
    try:
        inputs = source_inputs()
        for relative, row in inputs.items():
            target = output / "inputs" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / relative).read_bytes())
            target.chmod(row["mode"])
        report["source_inputs"] = inputs
        original = REFERENCE.read_text()
        bodies = [extract_body(original, name) for name in SIGNATURES]
        report["exact_linux_bodies"] = {
            name: {"bytes": len(body.encode()), "sha256": hashlib.sha256(body.encode()).hexdigest()}
            for name, body in zip(SIGNATURES, bodies)}
        source = output / "reference.c"
        source.write_text(PRELUDE + "\n".join(bodies) + WRAPPER)
        compiler = Path(shutil.which("cc") or "").resolve()
        assert compiler.is_file()
        report["compiler"] = identity(compiler)
        library = output / "reference.so"
        command = [str(compiler), "-std=c11", "-O2", "-fwrapv", "-fno-strict-overflow",
                   "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", str(source), "-o", str(library)]
        process = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        (output / "compile.stdout").write_bytes(process.stdout)
        (output / "compile.stderr").write_bytes(process.stderr)
        save(output / "compile.json", {"argv": command, "cwd": str(Path.cwd()), "returncode": process.returncode})
        assert process.returncode == 0, process.stderr.decode(errors="replace")
        report["reference_compiler_processes"] = 1
        report["library"] = identity(library)
        loaded = ctypes.CDLL(str(library))
        function = loaded.observe_old_timeval
        function.argtypes = [ctypes.c_uint64, ctypes.c_void_p]
        function.restype = None
        report["reference_library_loads"] = 1
        skipped = 0
        with (output / "observations.jsonl").open("w") as stream:
            for case in cases.selected_cases():
                result, expected = cases.expected(case)
                if result != 0:
                    assert result == reference.EINVAL
                    skipped += 1
                    continue
                raw = case["args"][0]
                prefix, suffix = bytes(range(32)), bytes(range(32, 64))
                initial = prefix + bytes(case["args"][1]) + suffix
                owner = ctypes.create_string_buffer(initial, len(initial))
                report["attempted_reference_calls"] += 1
                function(raw, ctypes.addressof(owner) + len(prefix))
                report["returned_reference_calls"] += 1
                observed = bytes(owner)
                row = {"id": case["id"], "raw": raw, "before_hex": initial.hex(),
                       "after_hex": observed.hex(), "expected_output_hex": bytes(expected[1]).hex()}
                stream.write(json.dumps(row, sort_keys=True) + "\n")
                stream.flush()
                assert observed == prefix + bytes(expected[1]) + suffix, row
        report["shape_cases_excluded_from_linux_reference"] = skipped
        assert report["returned_reference_calls"] > 0
        assert source_inputs() == inputs
        for relative, row in inputs.items():
            saved = output / "inputs" / relative
            assert saved.read_bytes() == (ROOT / relative).read_bytes()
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
