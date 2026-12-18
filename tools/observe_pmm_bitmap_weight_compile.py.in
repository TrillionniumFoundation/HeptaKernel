#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One bounded original-compiler observation of two fixed HIA sources."""
import ast
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parent
REPORT = {"schema": "heptakernel.pmm-packed-weight-original-compile.v1",
          "status": "STARTED", "commands": [], "objects": {}, "canonical": {},
          "source_signatures": {}, "inputs": {}, "native_or_linker_calls": 0,
          "kernel_or_guest_activation": False, "full_linux_complete": False}
MAX_FILE = 64 * 1024**2
MAX_TOTAL = 128 * 1024**2
PYTHON_BYTES = 6832784

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def need(value, message):
    if not value:
        raise ValueError(message)

def serial(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()

def read(path):
    need(not path.is_symlink() and path.is_file(), "ordinary file: " + str(path))
    raw = path.read_bytes()
    need(len(raw) <= MAX_FILE, "single-file limit")
    return raw

def save(relative, raw):
    path = ROOT / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
    return path

def budget(pending=0):
    total = PYTHON_BYTES
    count = 1
    for path in ROOT.rglob("*"):
        need(not path.is_symlink(), "task symlink")
        if path.is_dir():
            continue
        need(path.is_file(), "regular task member")
        size = path.stat().st_size
        need(size <= MAX_FILE, "member limit")
        total += size
        count += 1
    need(total + pending <= MAX_TOTAL, "whole physical budget")
    return {"physical_bytes": total, "physical_files": count,
            "pending": pending, "maximum": MAX_TOTAL,
            "external_python_bytes_included": PYTHON_BYTES}

def load_frame(raw):
    functions = {"need", "identity", "compiler_call", "source_signatures", "canonical_object"}
    constants = {"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"}
    selected = []
    found_functions = set()
    found_constants = set()
    for node in ast.parse(raw).body:
        if isinstance(node, ast.FunctionDef) and node.name in functions:
            selected.append(node)
            found_functions.add(node.name)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in constants:
                selected.append(node)
                found_constants.add(node.targets[0].id)
    need(found_functions == functions and found_constants == constants, "complete original closure")
    namespace = {"hashlib": hashlib, "struct": struct, "re": re,
                 "subprocess": subprocess, "time": time}
    exec(compile(ast.Module(body=selected, type_ignores=[]), "original-frame.py", "exec"), namespace)
    return namespace

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "Python -I -S -B")
    need(sys.version_info[:3] == (3, 13, 5) and os.getuid() == 1000 and os.getgid() == 1000,
         "original interpreter and user")
    need(not (ROOT / "output").exists(), "fresh output; no automatic replay")
    os.umask(0o077)
    started = time.monotonic()
    plan_raw = read(ROOT / "plan.json")
    plan = json.loads(plan_raw)
    need(identity(plan_raw)["git_blob"] == "ecb4fa495a1e9cb9bf706d1d98933107679819bf", "frozen plan")
    input_paths = [ROOT / "plan.json", ROOT / "observe_compile.py",
                   ROOT / "original-frame.py", ROOT / "original-compiler",
                   ROOT / "packed.hepta", ROOT / "consumer.hepta",
                   Path(plan["python"]["path"])]
    for path in input_paths:
        REPORT["inputs"][str(path)] = identity(read(path))
    need(REPORT["inputs"][str(Path(plan["python"]["path"]))] ==
         {k: plan["python"][k] for k in ("bytes", "sha256", "git_blob")}, "Python identity")
    frame_raw = read(ROOT / "original-frame.py")
    need(identity(frame_raw) == plan["frame"], "complete original frame helper")
    compiler = ROOT / "original-compiler"
    need(identity(read(compiler)) == plan["compiler"], "original compiler identity")
    need(stat.S_IMODE(compiler.stat().st_mode) == 0o500, "copied compiler mode")
    frame = load_frame(frame_raw)
    REPORT["source_checkpoint"] = plan["source_checkpoint"]
    REPORT["plan"] = identity(plan_raw)
    REPORT["original_helper"] = plan["frame"]
    REPORT["original_helper_main_called"] = False
    REPORT["limits"] = plan["limits"]
    REPORT["environment"] = {"python": sys.version, "uid": os.getuid(), "gid": os.getgid(),
                             "compiler_environment": {"PATH": "", "LC_ALL": "C"}}
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
    def deadline(signum, stack):
        raise TimeoutError("600 second outer wall deadline")
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(600)
    output = ROOT / "output" / "compile"
    output.mkdir(parents=True)
    for role in plan["order"]:
        spec = plan["roles"][role]
        source = read(ROOT / (role + ".hepta"))
        need(identity(source) == spec["identity"], "exact source " + role)
        authored = {"source_sha256": spec["identity"]["sha256"],
                    "metadata": spec["metadata"], "source_counts": spec["source_counts"]}
        REPORT["source_signatures"][role] = frame["source_signatures"](
            source, authored, spec["configuration"])
        objects = []
        for repeat in (1, 2):
            label = role + "-compile-" + str(repeat)
            save("output/commands/" + label + "-start.json",
                 serial({"label": label, "compiler": plan["compiler"], "stdin": identity(source),
                         "timeout_seconds": 120, "original_helper": plan["frame"]}))
            budget(3 * 1024**2)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024**2, MAX_FILE))
            try:
                raw = frame["compiler_call"](compiler, source, output, label, REPORT)
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
                if REPORT["commands"] and REPORT["commands"][-1]["label"] == label:
                    save("output/commands/" + label + "-result.json", serial(REPORT["commands"][-1]))
            objects.append(raw)
            budget()
        need(objects[0] == objects[1], "whole duplicate outputs " + role)
        REPORT["canonical"][role] = frame["canonical_object"](
            objects[0], spec["metadata"], spec["configuration"])
        save("output/compile/" + role + ".o", objects[0])
        REPORT["objects"][role] = identity(objects[0])
    need(len(REPORT["commands"]) == 4, "exactly four compiler calls")
    for name, expected in REPORT["inputs"].items():
        need(identity(read(Path(name))) == expected, "input reread: " + name)
    REPORT["all_fixed_inputs_reread"] = True
    REPORT["actual_original_compiler_calls"] = 4
    REPORT["seconds"] = round(time.monotonic() - started, 6)
    REPORT["budget_before_report"] = budget()
    REPORT["status"] = "TWO_SOURCES_ORIGINAL_DOUBLE_COMPILE_CANONICAL_PASS"
    signal.alarm(0)

def archive():
    members = []
    for path in sorted(ROOT.rglob("*")):
        need(not path.is_symlink(), "archive symlink")
        if path.is_file():
            raw = read(path)
            members.append((path.relative_to(ROOT).as_posix(), raw,
                            stat.S_IMODE(path.stat().st_mode)))
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, raw, mode in members:
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            info.mode = mode
            info.mtime = 0
            tar.addfile(info, io.BytesIO(raw))
    tar_raw = packed.getvalue()
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", filename="", mtime=0) as gz:
        gz.write(tar_raw)
    gz_raw = buffer.getvalue()
    budget(len(gz_raw))
    save("originals.tar.gz", gz_raw)
    receipt = {"schema": "heptakernel.pmm-packed-weight-compile-custody.v1",
               "status": REPORT["status"], "archive": identity(gz_raw),
               "TAR": identity(tar_raw),
               "members": {name: {**identity(raw), "mode": mode} for name, raw, mode in members},
               "original_subject_streams_complete": True,
               "system_library_complete_custody": False,
               "originals_removed": False, "budget_before_receipt": budget()}
    save("custody.json", serial(receipt))
    return receipt

if __name__ == "__main__":
    error = None
    try:
        main()
    except BaseException as exc:
        error = exc
        REPORT["status"] = "FAILED"
        REPORT["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        signal.alarm(0)
    save("output/report.json", serial(REPORT))
    receipt = archive()
    print(json.dumps({"status": REPORT["status"], "report": identity(read(ROOT / "output/report.json")),
                      "archive": receipt["archive"], "members": len(receipt["members"]),
                      "objects": REPORT["objects"], "new_native_linker_or_guest_calls": 0}))
    if error is not None:
        raise error
