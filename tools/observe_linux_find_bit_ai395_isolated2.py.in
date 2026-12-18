#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the fixed Linux find-bit HIA object and finite native ABI campaign."""
from pathlib import Path
import ast
import hashlib
import json
import os
import platform
import re
import resource
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback

SOURCE_ROOT = Path("/var/tmp/heptakernel-8180-findbit-resumed-02/source")
RESTORED = Path("/var/tmp/heptakernel-8180-findbit-resumed-02/restored")
HELPER = Path("/var/tmp/heptakernel-8180-findbit-resumed-02/helpers/original-frame-helpers.py")
OUTPUT = Path("/var/tmp/heptakernel-8180-findbit-resumed-02/native")
FIXED = {
    "src/linux_find_bit.hepta.in": "e23078d8cf68932002bdc6d9ebf8673129fa2f88",
    "compatibility/linux-find-bit-abi.json": "0af9d5efd565f3176395df66e85934b2069d89f7",
    "validation/expected-metadata.hex": "17b558449bee28c99a637b232771bffd3e445935",
    "native/find_bit_native.c": "1096ab91f8abaa4b009fa77114734ae92b356f95",
    "native/linux_reference.inc": "6ac80dd902de9adb7f77847f41051857b3e3f313",
}
COMPILER_BLOB = "56a78bd57f33313b8ecbec3a87cf10794940956f"
HELPER_BLOB = "9db079c9cea596c818119c425f3d9ce5ee15a585"
PRIOR_BLOB = "d14416ff0c043df0a1601db5f5aefe31740ab074"
TOOLS = ["/usr/bin/python3.14", "/usr/bin/gcc", "/usr/libexec/gcc/x86_64-linux-gnu/15/cc1",
         "/usr/libexec/gcc/x86_64-linux-gnu/15/collect2", "/usr/bin/as", "/usr/bin/ld"]
MAX_ALL = 128 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
INPUTS = {}
COMMANDS = []
REPORT = {"schema": "heptakernel.linux-find-bit-local-native-observation.v1",
          "status": "STARTED", "commands": COMMANDS, "actual_HIA_compiler_calls": 0,
          "actual_native_runs": 0, "actual_native_entries": 0,
          "host_kernel_activation": False, "guest_executions": 0,
          "whole_linux_acceptance": "HOLD"}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path, blob=None):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "ordinary input " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
         == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
         "stable whole read " + str(path))
    got = identity(raw)
    if blob is not None:
        need(got["git_blob"] == blob, "fixed original " + str(path))
    return raw, {**got, "mode": stat.S_IMODE(after.st_mode)}

def take(path, blob=None):
    raw, row = read(path, blob)
    name = str(path)
    need(name not in INPUTS or INPUTS[name] == row, "changed input")
    INPUTS[name] = row
    return raw

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "output symlink")
        if path.is_dir():
            continue
        _, row = read(path)
        result[str(path.relative_to(root))] = row
    return result

def budget(pending=0):
    outputs = inventory(OUTPUT) if OUTPUT.exists() else {}
    all_files = dict(INPUTS)
    all_files.update({str(OUTPUT / key): row for key, row in outputs.items()})
    need(all(row["bytes"] <= MAX_FILE for row in all_files.values()), "64MiB member cap")
    size = sum(row["bytes"] for row in all_files.values())
    need(size + pending <= MAX_ALL, "complete charged input/output128MiB budget")
    return {"charged_files": len(all_files), "bytes": size, "pending": pending,
            "maximum": MAX_ALL, "member_maximum": MAX_FILE}

def save(name, raw, mode=0o600):
    budget(len(raw))
    path = OUTPUT / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)
    need(read(path)[0] == raw, "saved whole original")
    return identity(raw)

def serial(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def verify_inputs():
    for name, expected in INPUTS.items():
        need(read(Path(name))[1] == expected, "final unchanged input " + name)

def original_helpers(raw):
    names = {"need", "identity", "write_new", "source_signatures", "canonical_object", "compiler_call"}
    constants = {"ELF_HEADER", "SECTION", "SYMBOL", "TYPE_IDS", "EFFECT_BITS"}
    nodes = []
    seen_functions, seen_constants = set(), set()
    for node in ast.parse(raw).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            nodes.append(node)
            seen_functions.add(node.name)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in constants:
                nodes.append(node)
                seen_constants.add(node.targets[0].id)
    need(seen_functions == names and seen_constants == constants, "complete original helper closure")
    ns = dict(re=re, struct=struct, hashlib=hashlib, subprocess=subprocess, time=time)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "<unchanged-original-frame-helpers>", "exec"), ns)
    REPORT["unchanged_original_helper_AST"] = [
        {"name": node.name if isinstance(node, ast.FunctionDef) else node.targets[0].id,
         "lineno": node.lineno, "end_lineno": node.end_lineno,
         "AST_sha256": hashlib.sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()}
        for node in nodes]
    return ns

def invoke(label, argv, timeout):
    row = {"label": label, "argv": argv, "cwd": str(OUTPUT / "native"),
           "environment": {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(OUTPUT / "native/tmp")},
           "timeout_seconds": timeout, "started": False}
    COMMANDS.append(row)
    proc = None
    began = time.monotonic()
    stdout = OUTPUT / "streams" / (label + ".stdout")
    stderr = OUTPUT / "streams" / (label + ".stderr")
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            proc = subprocess.Popen(argv, cwd=row["cwd"], env=row["environment"],
                                    stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    start_new_session=True)
            row["started"] = True
            proc.wait(timeout=timeout)
    except BaseException:
        if proc is not None and proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
        raise
    finally:
        row["exit_code"] = proc.returncode if proc else None
        row["elapsed_seconds"] = time.monotonic() - began
        for name, path in (("stdout", stdout), ("stderr", stderr)):
            if path.exists():
                row[name] = identity(read(path)[0])
        save("commands/" + label + ".json", serial(row))
    need(row["exit_code"] == 0, "process exit0 " + label)
    need(row["stderr"]["bytes"] == 0, "empty stderr " + label)
    budget()
    return read(stdout)[0]

def check_native_stream(raw):
    lines = raw.decode("ascii").splitlines()
    need(lines[0] == "FIND_BIT_NATIVE_V1" and lines[-1] == "DONE,4152,12,16620",
         "complete native header and final count")
    rows = [line for line in lines if line.startswith("ROW,")]
    guards = [line for line in lines if line.startswith("GUARD,")]
    need(len(lines) == 4152 + 12 + 2 and len(rows) == 4152 and len(guards) == 12,
         "exact native recipe line membership")
    for number, line in enumerate(rows):
        cells = line.split(",")
        need(len(cells) == 8 and cells[1] == str(number), "ordered whole native row")
        values = [int(value) for value in cells[2:]]
        need(all(0 <= value <= (1 << 64) - 1 for value in values), "u64 native results")
        need(all(value <= values[0] for value in values[2:]), "all results clamped to size")
    need([int(line.split(",")[1]) for line in guards] == list(range(12)),
         "ordered protected-page observations")
    return {"rows": 4152, "guard_rows": 12, "native_HIA_entries": 16620,
            "whole_stdout": identity(raw), "HIA_Linux_and_independent_bit_oracle_compared_in_child": True}

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize, "Python -I -S -B without optimization")
    need(not OUTPUT.exists(), "fresh output, no replay")
    os.umask(0o077)
    source = {name: take(SOURCE_ROOT / name, blob) for name, blob in FIXED.items()}
    helper_raw = take(HELPER, HELPER_BLOB)
    prior_raw = take(RESTORED / "original-views-report.json", PRIOR_BLOB)
    prior = json.loads(prior_raw)
    need(prior["status"] == "PASS" and len(prior["compiler_inputs"]) == 43,
         "original43 views toolchain qualification")
    ordinary = RESTORED / "ordinary"
    need({str(p.relative_to(ordinary)) for p in ordinary.rglob("*") if p.is_file()}
         == set(prior["compiler_inputs"]), "whole43 toolchain set")
    for name, wanted in prior["compiler_inputs"].items():
        raw = take(ordinary / name, wanted["git_blob"])
        need(identity(raw) == {key: wanted[key] for key in identity(raw)}, "whole43 triple")
    release = json.loads(take(ordinary / "report.json"))
    need(release["status"] == "PASS" and release["native_successor_rebuilds"] == 3
         and release["all_four_native_executables_byte_identical"] is True,
         "original compiler fixed-point receipt")
    compiler_raw = take(ordinary / "compiler-rebuilt-2", COMPILER_BLOB)
    own = take(Path(__file__).resolve())
    need(identity(own)["git_blob"] == os.environ["HEPTAKERNEL_OBSERVER_GIT_BLOB"],
         "whole frozen observer")
    tools = {}
    for name in TOOLS:
        path = Path(name).resolve(strict=True)
        tools[name] = {"canonical_path": str(path), **identity(take(path))}
    REPORT.update(python_version=sys.version, platform=platform.platform(), tools=tools,
                  whole_system_libraries_custody_claim=False, source={k: identity(v) for k, v in source.items()},
                  original_compiler=identity(compiler_raw), original_toolchain_files=43,
                  original_helper=identity(helper_raw), observer=identity(own))
    OUTPUT.mkdir(mode=0o700)
    for name in ("streams", "native", "compile", "native/tmp"):
        (OUTPUT / name).mkdir(mode=0o700)
    for name, raw in source.items():
        save("inputs/" + name, raw)
    save("inputs/observer.py", own)
    save("inputs/original-frame-helper.py", helper_raw)
    save("inputs/ordinary-qualification.json", prior_raw)
    helper = original_helpers(helper_raw)
    budget(len(compiler_raw))
    helper["write_new"](OUTPUT / "inputs/original-compiler", compiler_raw, 0o500)
    save("environment.json", serial({k: REPORT[k] for k in
         ("python_version", "platform", "tools", "whole_system_libraries_custody_claim")}))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    abi = json.loads(source["compatibility/linux-find-bit-abi.json"])
    metadata = {"source_export_order": [row["name"] for row in abi["exports"]],
                "source_import_order": [], "imports": {},
                "exports": {row["name"]: {"parameters": row["parameter_type_codes"],
                   "result": row["result_type_code"], "effects": row["effect_mask"],
                   "call_sites": 0} for row in abi["exports"]},
                "contract": 1, "magic": "HIALVW01", "section": ".hia.abi",
                "records": 4, "external_calls": 0, "expected_metadata_bytes": 1312}
    config = {"source_profile": "hepta.hia.program.link-views.v1", "contract": 1,
              "magic": "HIALVW01", "section": ".hia.abi", "records": 4,
              "external_calls": 0, "exports": 4}
    observed_abi = {"source_sha256": identity(source["src/linux_find_bit.hepta.in"])["sha256"],
                    "metadata": metadata, "source_counts": abi["source_counts"]}
    REPORT["signatures"] = helper["source_signatures"](source["src/linux_find_bit.hepta.in"], observed_abi, config)
    expected_metadata = bytes.fromhex(source["validation/expected-metadata.hex"].decode().strip())
    need(identity(expected_metadata) == abi["metadata"]["expected_raw"], "full expected1312 metadata")
    compiler = OUTPUT / "inputs/original-compiler"
    first = helper["compiler_call"](compiler, source["src/linux_find_bit.hepta.in"],
                                    OUTPUT / "compile", "compile-1", REPORT)
    second = helper["compiler_call"](compiler, source["src/linux_find_bit.hepta.in"],
                                     OUTPUT / "compile", "compile-2", REPORT)
    need(first == second, "two complete original compiler outputs")
    save("compile/candidate.o", first)
    REPORT["canonical_object"] = helper["canonical_object"](first, metadata, config)
    need(REPORT["canonical_object"]["metadata"] == identity(expected_metadata),
         "whole actual metadata equals authored bytes")
    REPORT["object"] = identity(first)
    REPORT["actual_HIA_compiler_calls"] = 2
    save("native/find_bit_native.c", source["native/find_bit_native.c"])
    save("native/linux_reference.inc", source["native/linux_reference.inc"])
    outputs = []
    for level in ("0", "2"):
        binary = OUTPUT / "native" / ("find-bit-O" + level)
        argv = ["/usr/bin/gcc", "-std=gnu11", "-O" + level, "-Wall", "-Wextra", "-Werror",
                "-fno-builtin", "-fno-strict-aliasing", "-fwrapv", "-fno-trapv",
                "-fno-pie", "-no-pie", "-Wl,-z,noexecstack",
                str(OUTPUT / "native/find_bit_native.c"), str(OUTPUT / "compile/candidate.o"),
                "-o", str(binary)]
        invoke("gcc-O" + level, argv, 120)
        raw = invoke("native-O" + level, [str(binary)], 60)
        REPORT["native_O" + level] = check_native_stream(raw)
        REPORT["actual_native_runs"] += 1
        REPORT["actual_native_entries"] += 16620
        outputs.append(raw)
    need(outputs[0] == outputs[1], "complete O0 and O2 native transcripts equal")
    verify_inputs()
    REPORT["all_fixed_inputs_and_43_toolchain_files_reread"] = True
    REPORT["inputs"] = INPUTS
    REPORT["artifacts_before_report"] = inventory(OUTPUT)
    REPORT["budget_before_report"] = budget()
    REPORT["status"] = "ORIGINAL_HIA_DOUBLE_COMPILE_AND_FINITE_NATIVE_ABI_PASS"
    save("report.json", serial(REPORT))
    budget()
    print(json.dumps({"status": REPORT["status"], "report": identity(read(OUTPUT / "report.json")[0]),
                      "object": REPORT["object"], "native_entries": REPORT["actual_native_entries"]}, sort_keys=True))

try:
    main()
except BaseException as error:
    REPORT.update(status="FAIL", error={"type": type(error).__name__, "message": str(error),
                                       "traceback": traceback.format_exc()}, inputs=INPUTS)
    REPORT["actual_HIA_compiler_calls"] = sum(row.get("started") is True and
        row["label"].startswith("compile-") for row in COMMANDS)
    if OUTPUT.is_dir() and not (OUTPUT / "report.json").exists():
        save("report.json", serial(REPORT))
    print(json.dumps({"status": "FAIL", "error": REPORT["error"],
                      "original_outputs_preserved": True, "automatic_retry": False}, sort_keys=True))
    raise SystemExit(1)
