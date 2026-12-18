from pathlib import Path
import ast
import ctypes
import hashlib
import json
import os
import resource
import signal
import stat
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
COMPILE_ROOT = Path("/tmp/heptakernel-reciprocal-8180-01")
OUT = ROOT / "native-01"
HARNESS = COMPILE_ROOT / "source/tests/linux_reciprocal_native.c"
OBJECT = COMPILE_ROOT / "compile-01/reciprocal.o"
OWNERSHIP = ROOT / "inputs/original-owner.py"
FRAME = COMPILE_ROOT / "inputs/original-frame.py"
REFERENCE = COMPILE_ROOT / "source/tests/linux_reciprocal_reference.h"
EXPECTED = COMPILE_ROOT / "source/validation/linux-reciprocal-source-8180/expected-native.stdout"

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("Expected ordinary file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("Input changed: " + str(path))
    return raw

def select(path, blob, names, namespace):
    raw = regular(path)
    if identity(raw)["git_blob"] != blob:
        raise ValueError("Source identity: " + str(path))
    tree = ast.parse(raw, filename=str(path))
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if len(selected) != len(names) or {node.name for node in selected} != set(names):
        raise ValueError("Exact function selection")
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), "exec"), namespace)
    return identity(raw)

def child_limits():
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 ** 2, 8 * 1024 ** 2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def main():
    source = regular(HARNESS)
    raw_object = regular(OBJECT)
    reference = regular(REFERENCE)
    expected_stdout = regular(EXPECTED)
    if identity(reference)["git_blob"] != "d4005f13fa943b89b18a1d009743d774e943fd62":
        raise ValueError("Frozen Linux reciprocal reference header")
    if identity(expected_stdout) != {"bytes": 435, "sha256": "cd9196de8c24fa28938349f7d3ca2bae1c92e682bfc5cc787b3a9849119dee34", "git_blob": "117a7cd5caa6f1babff86c662bdbccd1238eb0bd"}:
        raise ValueError("Frozen exact arithmetic result")
    if identity(source)["git_blob"] != "e4bac98b65d6498d89c965e3e24fdc514139238f" or identity(raw_object) != {"bytes": 3320, "sha256": "e43bc8161b8ae8cdc05ca955a8918b61c31f4480f462824a5d4940de42b1f696", "git_blob": "cc141ae072cc46a4cc88fa4b33abed5ab6a738db"}:
        raise ValueError("Frozen native inputs")
    gcc = Path("/usr/bin/gcc").resolve(strict=True)
    gcc_raw = regular(gcc)
    if identity(gcc_raw)["git_blob"] != "64bfade7b0b4c125a28c6a56b8c5acd951304923":
        raise ValueError("Expected host GCC")
    ownership_source = select(OWNERSHIP, "3a33f41f815cafc1950df46d5d1755093145ecba",
                              ["owned_child_pids", "begin_child_ownership", "close_owned_descendants", "wrapper_stop_signal"], globals())
    namespace = {"struct": struct, "hashlib": hashlib,
                 "ELF_HEADER": struct.Struct("<16sHHIQQQIHHHHHH"),
                 "SECTION": struct.Struct("<IIQQQQIIQQ"), "SYMBOL": struct.Struct("<IBBHQQ")}
    frame_source = select(FRAME, "9db079c9cea596c818119c425f3d9ce5ee15a585",
                          ["need", "identity", "canonical_object"], namespace)
    names = ["native_linux_reciprocal_value_packed", "native_linux_reciprocal_divide_packed"]
    metadata = {"source_export_order": names, "source_import_order": [], "imports": {},
                "exports": {
                    names[0]: {"parameters": [3], "result": 1, "effects": 8, "call_sites": 0},
                    names[1]: {"parameters": [3, 1], "result": 3, "effects": 8, "call_sites": 0}}}
    profile = {"section": ".hia.abi", "magic": "HIALVW01", "records": 2, "external_calls": 0, "contract": 1}
    canonical = namespace["canonical_object"](raw_object, metadata, profile)
    OUT.mkdir(mode=0o700)
    ownership = begin_child_ownership()
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(signum, wrapper_stop_signal)
    signal.setitimer(signal.ITIMER_REAL, 180)
    report = {"schema": "heptakernel.reciprocal-native.v1", "status": "STARTED",
              "harness": identity(source), "object": identity(raw_object), "gcc": identity(gcc_raw),
              "reference": identity(reference), "expected_stdout": identity(expected_stdout),
              "ownership_source": ownership_source, "frame_source": frame_source,
              "canonical_object": canonical, "metadata": metadata, "profile": profile,
              "ownership": ownership, "commands": [], "new_hia_compilations": 0,
              "new_guest_entries": 0, "full_linux_acceptance": "HOLD"}

    def invoke(label, argv, timeout):
        stdout = OUT / (label + ".stdout")
        stderr = OUT / (label + ".stderr")
        row = {"label": label, "argv": argv, "cwd": str(ROOT), "timeout_seconds": timeout,
               "environment": {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}}
        report["commands"].append(row)
        process = None
        started = time.monotonic()
        try:
            with stdout.open("xb") as out, stderr.open("xb") as err:
                process = subprocess.Popen(argv, cwd=ROOT, env=row["environment"], stdin=subprocess.DEVNULL,
                                           stdout=out, stderr=err, close_fds=True, preexec_fn=child_limits)
                process.wait(timeout=timeout)
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait()
            row["exit_code"] = None if process is None else process.returncode
            row["elapsed_seconds"] = time.monotonic() - started
            row["cleanup"] = close_owned_descendants(ownership)
            for name, path in (("stdout", stdout), ("stderr", stderr)):
                if path.exists():
                    path.chmod(0o600)
                    row[name] = identity(regular(path))
        if row["exit_code"] != 0 or row["cleanup"]["closed"] is not True or row["cleanup"]["signals"] or row["cleanup"]["reaped"]:
            raise ValueError("Command failed or left owned children: " + label)
        if row["stderr"]["bytes"]:
            raise ValueError("Unexpected stderr: " + label)
        return regular(stdout)

    try:
        native = OUT / "reciprocal-native"
        invoke("gcc-build", [str(gcc), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-builtin",
                             "-fno-pie", "-no-pie", "-Wl,-z,noexecstack", str(HARNESS), str(OBJECT), "-o", str(native)], 60)
        native_raw = regular(native)
        report["native"] = identity(native_raw)
        observed_stdout = invoke("native", [str(native)], 60)
        if observed_stdout != expected_stdout:
            raise ValueError("Exact frozen arithmetic result mismatch: " + json.dumps(
                {"expected": identity(expected_stdout), "actual": identity(observed_stdout)}, sort_keys=True))
        # The complete single JSON line and final LF have already matched exactly.
        observed = json.loads(observed_stdout)
        if regular(HARNESS) != source or regular(REFERENCE) != reference or regular(EXPECTED) != expected_stdout or regular(OBJECT) != raw_object or regular(gcc) != gcc_raw or regular(native) != native_raw:
            raise ValueError("Frozen input or native output changed")
        report.update(status="NATIVE_ARITHMETIC_SEMANTICS_PASS", result=observed, inputs_and_native_unchanged=True,
                      dynamic_host_scope="GCC executable and selected source helpers are pinned; this does not claim a hermetic libc or full host SDK.")
    except BaseException as exc:
        report.update(status="FAIL", error=type(exc).__name__ + ": " + str(exc))
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        report["final_cleanup"] = close_owned_descendants(ownership)
        if report["final_cleanup"]["closed"] is not True:
            report["status"] = "CLOSURE_UNKNOWN"
        (OUT / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
