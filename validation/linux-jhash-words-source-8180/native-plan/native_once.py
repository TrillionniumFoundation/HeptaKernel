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
COMPILE_ROOT = Path("/tmp/heptakernel-jhash-words-8180-01")
OUT = ROOT / "native-01"
HARNESS = ROOT / "source/tests/linux_jhash_words_native.c"
OBJECT = COMPILE_ROOT / "compile-01/jhash-words.o"
OWNERSHIP = ROOT / "inputs/original-owner.py"
FRAME = COMPILE_ROOT / "inputs/original-frame.py"
REFERENCE = ROOT / "source/tests/linux_jhash_words_reference.h"
INCLUDED_REFERENCE = ROOT / "source/tests/linux_jhash2_reference.h"
EXPECTED = ROOT / "source/validation/linux-jhash-words-source-8180/fixture/expected-native.stdout"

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
    included_reference = regular(INCLUDED_REFERENCE)
    expected_stdout = regular(EXPECTED)
    if identity(reference)["git_blob"] != "531b4712e4830edd69490a6b094a3a3c600d7d5d" or identity(included_reference)["git_blob"] != "bfb91299ead0a351daff040b3a6156d94bad2573":
        raise ValueError("Frozen Linux fixed-word and included jhash2 reference headers")
    if identity(expected_stdout) != {"bytes": 286, "sha256": "b88d18a198aa53708df65678263a1d1c8b43f4f7637978f94de284e61cd8ca45", "git_blob": "b9c23eb27a2833af90f1f0054a3e60d0ffdf45eb"}:
        raise ValueError("Frozen exact fixed-word jhash fixture result")
    if identity(source)["git_blob"] != "b94c355ab32680d4c0fd0ff9bcb4869538cf04e7" or identity(raw_object) != {"bytes": 4400, "sha256": "5fb85c8f51033018f7c22e53f0ca8a06f284c731b84670e7cc7ed22e73c0338f", "git_blob": "245c0e14413cf156bf60e68b6a23c270459dfd2d"}:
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
    names = ["native_linux_jhash_3words", "native_linux_jhash_2words", "native_linux_jhash_1word"]
    metadata = {"source_export_order": names, "source_import_order": [], "imports": {},
                "exports": {name: {"parameters": [3] * (4 - index), "result": 3, "effects": 8, "call_sites": 0} for index, name in enumerate(names)}}
    profile = {"section": ".hia.abi", "magic": "HIALVW01", "records": 3, "external_calls": 0, "contract": 1}
    canonical = namespace["canonical_object"](raw_object, metadata, profile)
    OUT.mkdir(mode=0o700)
    ownership = begin_child_ownership()
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM):
        signal.signal(signum, wrapper_stop_signal)
    signal.setitimer(signal.ITIMER_REAL, 180)
    report = {"schema": "heptakernel.jhash-words-native.v1", "status": "STARTED",
              "harness": identity(source), "object": identity(raw_object), "gcc": identity(gcc_raw),
              "reference": identity(reference), "included_reference": identity(included_reference), "expected_stdout": identity(expected_stdout),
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
        native = OUT / "jhash-words-native"
        invoke("gcc-build", [str(gcc), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-builtin",
                             "-fno-pie", "-no-pie", "-Wl,-z,noexecstack", str(HARNESS), str(OBJECT), "-o", str(native)], 60)
        native_raw = regular(native)
        report["native"] = identity(native_raw)
        observed_stdout = invoke("native", [str(native)], 60)
        if observed_stdout != expected_stdout:
            raise ValueError("Exact frozen fixed-word jhash result mismatch: " + json.dumps(
                {"expected": identity(expected_stdout), "actual": identity(observed_stdout)}, sort_keys=True))
        # The complete compact JSON stream and final LF have already matched exactly.
        observed = json.loads(observed_stdout.rsplit(b"\n", 2)[-2])
        if regular(HARNESS) != source or regular(REFERENCE) != reference or regular(INCLUDED_REFERENCE) != included_reference or regular(EXPECTED) != expected_stdout or regular(OBJECT) != raw_object or regular(gcc) != gcc_raw or regular(native) != native_raw:
            raise ValueError("Frozen input or native output changed")
        report.update(status="NATIVE_JHASH_WORDS_SEMANTICS_PASS", result=observed, inputs_and_native_unchanged=True,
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
