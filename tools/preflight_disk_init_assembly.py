#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the original disk-init assembly against the current runtime builder.

This command assembles and inspects one relocatable object. It never builds HIA
providers, links an image, loads the object, executes a subject, or starts QEMU.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assembly preflight requires assertions; disable -O")
sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SELF = Path(__file__).resolve()
DOC = ROOT / "docs/native-disk-init-assembly-preflight.md"
SCHEMA = "heptakernel.disk-init-assembly-preflight.v1"
EXTRA_UNDEFINED = {
    "native_syscall_capture", "native_disk_init_irq_user",
    "native_disk_init_timer_irq", "__kernel_start", "__kernel_end",
}
ENVIRONMENT_KEYS = (
    "PATH", "COMPILER_PATH", "GCC_EXEC_PREFIX", "LIBRARY_PATH",
    "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH",
    "LANG", "LC_ALL", "LC_CTYPE",
)


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": digest(raw)}


def executable(name):
    found = shutil.which(str(name))
    assert found, ("executable not found", str(name))
    path = Path(found).resolve()
    assert path.is_file(), path
    return path


def run(output, name, argv, commands):
    """Retain complete bytes even when a command fails or times out."""
    argv = [str(value) for value in argv]
    started = time.monotonic_ns()
    timed_out = False
    try:
        result = subprocess.run(
            argv, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=90, check=False,
        )
        stdout, stderr, exit_code = result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired as error:
        stdout, stderr, exit_code = error.stdout or b"", error.stderr or b"", 124
        timed_out = True
    except OSError as error:
        stdout, stderr, exit_code = b"", (repr(error) + "\n").encode(), 127
    stdout_path, stderr_path = output / (name + ".stdout"), output / (name + ".stderr")
    stdout_path.write_bytes(stdout)
    stderr_path.write_bytes(stderr)
    row = {
        "name": name, "argv": argv, "cwd": str(ROOT),
        "exit_code": exit_code, "timed_out": timed_out,
        "elapsed_ns": time.monotonic_ns() - started,
        "stdout": identity(stdout_path), "stderr": identity(stderr_path),
    }
    commands.append(row)
    write_json(output / "commands.json", commands)
    assert exit_code == 0, row
    return stdout


def git_inventory(output, git, commands):
    top = run(output, "git-root", [git, "rev-parse", "--show-toplevel"], commands)
    assert Path(top.decode().strip()).resolve() == ROOT
    object_format = run(output, "git-object-format",
                        [git, "rev-parse", "--show-object-format"], commands)
    assert object_format.strip() == b"sha1", object_format
    head = run(output, "git-head", [git, "rev-parse", "HEAD"], commands).decode().strip()
    tree = run(output, "git-tree", [git, "rev-parse", "HEAD^{tree}"], commands).decode().strip()
    raw = run(output, "git-tree-files",
              [git, "ls-tree", "-r", "-z", "--full-tree", "HEAD"], commands)
    run(output, "git-status",
        [git, "status", "--porcelain=v1", "-z", "--untracked-files=normal"], commands)
    entries = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        header, name = item.split(b"\t", 1)
        mode, kind, blob = header.decode("ascii").split()
        name = name.decode("utf-8")
        assert name not in entries, name
        entries[name] = {"mode": mode, "type": kind, "git_blob": blob}
    return {"head": head, "tree": tree, "object_format": "sha1"}, entries


def snapshot_sources(builder, output, git_files, report):
    runtime_paths = {Path(path) for path in builder.source_paths()}
    paths = runtime_paths | {SELF, DOC}
    normalized, problems = {}, []
    for path in sorted(paths):
        try:
            name = str(path.relative_to(ROOT))
        except ValueError:
            problems.append({"path": str(path), "reason": "outside repository"})
            continue
        if path.is_symlink() or not path.is_file():
            problems.append({"path": name, "reason": "not a materialized regular file"})
            continue
        if path.resolve() != path:
            problems.append({"path": name, "reason": "noncanonical or symlinked path"})
            continue
        entry = git_files.get(name)
        if not entry or entry["type"] != "blob" or entry["mode"] not in ("100644", "100755"):
            problems.append({"path": name, "reason": "not a regular file in HEAD"})
            continue
        normalized[name] = path
    report["source_materialization_problems"] = problems
    report["declared_runtime_source_paths"] = sorted(
        str(path.relative_to(ROOT)) for path in runtime_paths
        if path.is_relative_to(ROOT)
    )
    assert not problems, ("materialize the complete current builder.source_paths() checkout", problems)
    records = {}
    for name, path in sorted(normalized.items()):
        raw = path.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        assert blob == git_files[name]["git_blob"], ("source differs from HEAD", name)
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        records[name] = {
            "bytes": len(raw), "sha256": digest(raw), "git_blob": blob,
            "mode": git_files[name]["mode"],
        }
    report["source_inputs"] = records
    report["source_input_count"] = len(records)
    report["helper_inputs"] = sorted(
        str(path.relative_to(ROOT)) for path in ({SELF, DOC} - runtime_paths)
    )
    return records


def reread_sources(records, output):
    for name, row in records.items():
        raw = (ROOT / name).read_bytes()
        assert len(raw) == row["bytes"] and digest(raw) == row["sha256"], name
        assert (output / "inputs" / name).read_bytes() == raw, name
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        assert blob == row["git_blob"], name


def artifact_manifest(output):
    records = {}
    for path in sorted(output.rglob("*")):
        assert not path.is_symlink(), path
        if not path.is_file() or path in (output / "report.json", output / "artifact-manifest.json"):
            continue
        raw = path.read_bytes()
        records[str(path.relative_to(output))] = {"bytes": len(raw), "sha256": digest(raw)}
    target = output / "artifact-manifest.json"
    write_json(target, records)
    assert json.loads(target.read_bytes()) == records
    for name, row in records.items():
        raw = (output / name).read_bytes()
        assert row == {"bytes": len(raw), "sha256": digest(raw)}, name
    return {**identity(target), "files": len(records), "all_artifacts_reread": True}


def preflight(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    commands = []
    report = {
        "schema": SCHEMA, "status": "RUNNING", "output": str(output),
        "repository": str(ROOT),
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {name: os.environ.get(name) for name in ENVIRONMENT_KEYS},
        "assembly_attempted": False, "assembly_compilations": 0,
        "native_provider_builds": 0, "native_calls": 0, "subject_executions": 0,
        "privileged_executions": 0, "guest_executions": 0,
        "full_link_performed": False, "runtime_qualified": False,
        "full_linux_acceptance": "HOLD",
    }
    write_json(output / "report.json", report)
    failure = None
    try:
        tool_paths = {name: executable(name) for name in ("git", "cc", "nm", "objdump")}
        tool_paths["python"] = Path(sys.executable).resolve()
        tool_records = {name: identity(path) for name, path in tool_paths.items()}
        report["tools"] = tool_records
        revision, git_files = git_inventory(output, tool_paths["git"], commands)
        report["revision"] = revision
        sys.path.insert(0, str(ROOT / "tools"))
        builder = importlib.import_module("build_disk_init_runtime")
        assert Path(builder.__file__).resolve() == ROOT / "tools/build_disk_init_runtime.py"
        sources = snapshot_sources(builder, output, git_files, report)
        report["boot_source"] = sources[str(builder.BOOT.relative_to(ROOT))]
        report["linker_source"] = sources[str(builder.LINKER.relative_to(ROOT))]
        report["linker_scope"] = "bytes bound only; no link or layout proof"
        write_json(output / "report.json", report)
        run(output, "cc-version", [tool_paths["cc"], "--version"], commands)
        for name in ("cc1", "as"):
            value = run(output, "cc-program-" + name,
                        [tool_paths["cc"], "-print-prog-name=" + name], commands).decode().strip()
            path = Path(value)
            if path.is_absolute():
                path = path.resolve()
            elif "/" in value:
                path = (ROOT / path).resolve()
            else:
                path = executable(value)
            assert path.is_file(), path
            tool_paths[name] = path
            tool_records[name] = identity(path)
        observer = output / "runtime.o"
        argv = [tool_paths["cc"], "-m64", "-c", "-nostdlib", "-fno-pie",
                builder.BOOT, "-o", observer]
        report["assembly_attempted"] = True
        run(output, "assemble", argv, commands)
        report["assembly_compilations"] = 1
        object_identity = identity(observer)
        report["assembly_object"] = object_identity
        disassembly = run(output, "disassembly", [tool_paths["objdump"], "-dr", observer], commands)
        undefined = run(output, "undefined", [tool_paths["nm"], "-u", observer], commands)
        dis = disassembly.decode()
        observed = {line.split()[-1].decode() for line in undefined.splitlines()}
        wanted = set(builder.CALLS.values()) | EXTRA_UNDEFINED
        relocations = {
            target: len(re.findall(r"\bR_X86_64_PLT32\s+" + re.escape(target) + r"-", dis))
            for target in builder.CALLS.values()
        }
        report.update(
            call_mapping=dict(builder.CALLS),
            expected_undefined_symbols=sorted(wanted),
            observed_undefined_symbols=sorted(observed),
            missing_undefined_symbols=sorted(wanted - observed),
            unexpected_undefined_symbols=sorted(observed - wanted),
            call_relocation_counts=relocations,
            undefined_symbol_count=len(observed),
            expected_call_targets=len(set(builder.CALLS.values())),
        )
        write_json(output / "report.json", report)
        assert observed == wanted, (
            "undefined symbols differ from the current builder",
            report["missing_undefined_symbols"], report["unexpected_undefined_symbols"],
        )
        builder.check_assembly_disassembly(dis, observer)
        for target in builder.CALLS.values():
            assert relocations[target] == 1, (target, relocations[target])
        boot_text = builder.BOOT.read_text()
        assert all(word not in boot_text for word in
                   ("SCENARIO", "CALL_COUNT", "isa-debug-exit", ".incbin"))
        assert "native_vfs_syscall_frame" not in dis and "adapt_frame" not in boot_text
        report["checks"] = {
            "exact_undefined_set": True,
            "original_assembly_disassembly_policy": True,
            "one_original_plt_relocation_per_call_target": True,
            "original_boot_text_exclusions": True,
        }
        reread_sources(sources, output)
        assert identity(observer) == object_identity
        for name, row in tool_records.items():
            assert identity(tool_paths[name]) == row, name
        assert run(output, "git-head-after",
                   [tool_paths["git"], "rev-parse", "HEAD"], commands).decode().strip() == revision["head"]
        assert run(output, "git-tree-after",
                   [tool_paths["git"], "rev-parse", "HEAD^{tree}"], commands).decode().strip() == revision["tree"]
        for row in commands:
            assert identity(row["stdout"]["path"]) == row["stdout"], row["name"]
            assert identity(row["stderr"]["path"]) == row["stderr"], row["name"]
        assert json.loads((output / "commands.json").read_bytes()) == commands
        report.update(
            status="PASS", all_sources_and_snapshots_reread=True,
            all_tools_reread=True, whole_assembly_object_reread=True,
            all_command_output_bytes_reread=True, unchanged_git_head=True,
        )
    except BaseException as error:
        failure = error
        report.update(status="FAIL", error=repr(error))
        (output / "exception.txt").write_text(traceback.format_exc())
    finally:
        report["commands"] = commands
        report["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            report["artifact_manifest"] = artifact_manifest(output)
        except BaseException as error:
            report.update(status="FAIL", artifact_manifest_error=repr(error))
            if failure is None:
                failure = error
        write_json(output / "report.json", report)
    if failure is not None:
        raise failure
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = preflight(args.output)
    print(json.dumps({
        key: report[key] for key in (
            "schema", "status", "revision", "source_input_count", "assembly_object",
            "undefined_symbol_count", "expected_call_targets", "assembly_compilations",
            "native_provider_builds", "native_calls", "subject_executions",
            "privileged_executions", "guest_executions", "full_link_performed",
            "runtime_qualified", "full_linux_acceptance", "artifact_manifest",
        )
    }, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
