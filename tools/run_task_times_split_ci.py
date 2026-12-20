#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify split times projections and their unchanged combined reference."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Times CI requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
OUTPUT = ROOT / "build/task-times-split-ci"
CORE_REF = "f33d8da316de8fdf27b504371f1a5310997ff548"
KERNEL_REF = "565ee9bb13c06e6aaf748611747617379b76c4c2"
WORKFLOW = ROOT / ".github/workflows/native-task-times-split.yml"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def write_new(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    assert Path(path).read_bytes() == raw

def replace_report(value):
    path = OUTPUT / "report.json"
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    temporary = OUTPUT / "report.writing.json"
    with temporary.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes() == raw

def git(root, *arguments):
    return subprocess.check_output(["git", "-C", str(root), *arguments])

def materialize():
    for name, expected in (("hepta-core", CORE_REF), ("hepta-kernel", KERNEL_REF)):
        root = ROOT / ".toolchain" / name
        assert git(root, "rev-parse", "HEAD").decode().strip() == expected
        tree = ast.parse((root / "tools/hia_selfhost_contract.py").read_text())
        entries = [node.value for node in tree.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == "SOURCE_FILES"
                           for target in node.targets)]
        assert len(entries) == 1
        files = ast.literal_eval(entries[0])
        assert all(isinstance(name, str) and not name.startswith("/")
                   and ".." not in Path(name).parts for name in files)
        subprocess.run(["git", "-C", str(root), "sparse-checkout", "add", "--stdin"],
                       input="".join("/" + name + "\n" for name in files), text=True, check=True)
        assert git(root, "rev-parse", "HEAD").decode().strip() == expected
    print(json.dumps(dict(status="PASS", materialized_original_source_manifests=True)))

def tracked_manifest(root, names, expected):
    root = root.resolve()
    head = git(root, "rev-parse", "HEAD").decode().strip()
    assert head == expected
    assert git(root, "status", "--porcelain=v1", "--untracked-files=no") == b""
    names = sorted(set(names))
    raw = git(root, "ls-tree", "-rz", head, "--", *names)
    blobs = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        header, name = record.split(b"\t", 1)
        mode, kind, digest = header.decode().split()
        assert kind == "blob" and mode in ("100644", "100755")
        blobs[name.decode()] = dict(mode=mode, git_blob=digest)
    assert set(blobs) == set(names)
    rows = {}
    for name in names:
        path = root / name
        assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root)
        data = path.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        assert blob == blobs[name]["git_blob"], name
        rows[name] = dict(bytes=len(data), sha256=sha(data), **blobs[name])
    return dict(commit=head, inputs=rows, tracked_tree_clean=True)

def source_manifest():
    import task_times_split_build_support as native
    expected = os.environ["GITHUB_SHA"]
    assert len(expected) == 40 and all(c in "0123456789abcdef" for c in expected)
    paths = set(native.source_paths())
    paths.update((Path(__file__).resolve(), WORKFLOW,
                  ROOT / "tools/bootstrap_hia.py",
                  ROOT / "tools/bootstrap_hia_kernel.py"))
    names = [str(path.relative_to(ROOT)) for path in sorted(paths)]
    source = tracked_manifest(ROOT, names, expected)
    producers = {}
    for name, ref in (("hepta-core", CORE_REF), ("hepta-kernel", KERNEL_REF)):
        root = ROOT / ".toolchain" / name
        present = [entry.decode() for entry in git(root, "ls-files", "-z").split(b"\0")
                   if entry and (root / entry.decode()).is_file()]
        assert present
        producers[name] = tracked_manifest(root, present, ref)
    core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
    kernel_lock = json.loads((ROOT / "compatibility/hia-kernel-toolchain-lock.json").read_bytes())
    disjoint_lock = json.loads((ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json").read_bytes())
    assert core_lock["commit"] == CORE_REF and kernel_lock["commit"] == KERNEL_REF
    assert core_lock["compiler_sha256"] == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    assert kernel_lock["compiler_sha256"] == "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
    assert disjoint_lock["compiler_sha256"] == "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
    return dict(schema="heptakernel.task-times-split-ci-inputs.v1",
                source=source, producers=producers, python=identity(sys.executable))

def snapshot(phase):
    report = source_manifest()
    path = OUTPUT / ("source-" + phase + ".json")
    write_new(path, report)
    if phase == "after":
        assert report == json.loads((OUTPUT / "source-before.json").read_bytes())
    print(json.dumps(dict(status="PASS", phase=phase,
                          source_commit=report["source"]["commit"],
                          source_files=len(report["source"]["inputs"]),
                          new_subject_entries=0)))

def final_summary():
    native = json.loads((ROOT / "build/task-times-split-native/report.json").read_bytes())
    original = json.loads((ROOT / "build/task-times-split-reference-native/report.json").read_bytes())
    host = json.loads((ROOT / "build/task-times-split-host/report.json").read_bytes())
    reference = json.loads((ROOT / "build/task-times-split-host/linux-reference/report.json").read_bytes())
    assert native["status"] == original["status"] == "COMPILED"
    assert (native["object_count"], native["record_count"], native["export_count"],
            native["external_relocations"], native["metadata_bytes"]) == (1, 2, 2, 0, 672)
    assert (original["object_count"], original["record_count"], original["export_count"],
            original["external_relocations"], original["metadata_bytes"]) == (1, 1, 1, 0, 352)
    for report in (native, original):
        assert report["stack"]["fixed_stack_bytes"] == 65536
        assert report["stack"]["minimum_capacity_multiple"] == 3
        assert report["stack"]["additional_reserve_bytes"] == 4096
        assert report["stack"]["required_stack_bytes"] <= 65536
        assert report["native_admission_gate_executed"] is True
    assert host["status"] == "PASS" and host["subject_entry_calls"] == 1284
    assert (host["split_subject_entry_calls"], host["original_reference_entry_calls"]) == (914, 370)
    assert (host["totals"]["successes"], host["totals"]["refusals"]) == (1190, 94)
    assert host["totals"]["by_operation"] == dict(project=370, tms=457, elapsed=457)
    assert host["verification"]["entries"] == 1284 and host["host_runtime_qualified"] is True
    assert host["verification"]["cross_interface"] == dict(
        valid_native_equalities=356, invalid_HZ_native_independence=14,
        elapsed_CPU_root_required=False, tms_clock_root_required=False)
    counts = host["last_persisted_prefix"]["counts"]
    assert counts["phase"] == "DONE"
    assert (counts["attempts"], counts["returns"], counts["raw_records"], counts["verified"]) == (1284, 1284, 1284, 1284)
    assert host["actual_times_calls"] == host["actual_jiffies_samples"] == 0
    assert host["syscall_complete"] is False and host["full_linux_acceptance"] == "HOLD"
    assert reference["status"] == "PASS" and reference["compiled_reference_calls"] == 1780
    assert reference["successful_value_cases"] == 356
    assert reference["actual_times_syscalls"] == reference["native_HIA_calls"] == 0
    summary = dict(schema="heptakernel.task-times-split-ci-summary.v1", status="PASS",
                   source_commit=os.environ["GITHUB_SHA"],
                   subject_source=native["binding"]["contract"]["source_identity"],
                   native_entries=1284, split_entries=914, original_reference_entries=370,
                   successes=1190, refusals=94, valid_native_equalities=356,
                   invalid_HZ_native_independence=14, linux_conversion_function_calls=1780,
                   actual_times_syscalls=0, required_stack_bytes=native["stack"]["required_stack_bytes"],
                   original_reference_stack_bytes=original["stack"]["required_stack_bytes"],
                   fixed_stack_bytes=65536, default_runtime_qualified=False, full_linux_acceptance="HOLD",
                   reports=[identity(ROOT / name) for name in
                            ("build/task-times-split-native/report.json",
                             "build/task-times-split-reference-native/report.json",
                             "build/task-times-split-host/report.json",
                             "build/task-times-split-host/linux-reference/report.json")])
    write_new(OUTPUT / "summary.json", summary)
    print(json.dumps(summary, sort_keys=True))

def run_command(name, argv, seconds):
    assert name and name.replace("-", "").isalnum()
    directory = OUTPUT / "commands" / name
    directory.mkdir(parents=True, exist_ok=False)
    command = ["timeout", "--signal=TERM", "--kill-after=30s", str(seconds) + "s", *argv]
    receipt = dict(name=name, argv=command, cwd=str(ROOT),
                   started_unix_ns=time.time_ns(), state="STARTED",
                   returncode=None, source_commit=os.environ["GITHUB_SHA"])
    write_new(directory / "started.json", receipt)
    with (directory / "stdout").open("xb") as stdout, (directory / "stderr").open("xb") as stderr:
        try:
            complete = subprocess.run(command, cwd=ROOT, stdout=stdout, stderr=stderr, check=False)
            code = complete.returncode
        except BaseException:
            stdout.flush()
            stderr.flush()
            raise
        stdout.flush()
        stderr.flush()
        os.fsync(stdout.fileno())
        os.fsync(stderr.fileno())
    receipt.update(state="COMPLETED", finished_unix_ns=time.time_ns(), returncode=code,
                   stdout=identity(directory / "stdout"), stderr=identity(directory / "stderr"))
    write_new(directory / "completed.json", receipt)
    with (directory / "exit").open("x") as stream:
        stream.write(str(code) + "\n")
    print(json.dumps(dict(stage=name, returncode=code,
                          stdout_bytes=receipt["stdout"]["bytes"],
                          stderr_bytes=receipt["stderr"]["bytes"])), flush=True)
    for filename, stream in (("stdout", sys.stdout), ("stderr", sys.stderr)):
        tail = (directory / filename).read_bytes()[-8192:]
        if tail:
            print(tail.decode(errors="replace"), file=stream, flush=True)
    return receipt

def run():
    assert Path.cwd().resolve() == ROOT
    assert sys.version_info[:2] == (3, 12)
    OUTPUT.mkdir(parents=True, exist_ok=False)
    python = [sys.executable, "-I", "-S", "-B"]
    self_command = python + [str(Path(__file__).resolve())]
    make = ["make", "-f", "tools/task_times_split.mk", "-j1"]
    variable = "TASK_TIMES_SPLIT_PYTHON=" + sys.executable
    stages = [
        ("materialize", self_command + ["--materialize"], 180),
        ("source-before", self_command + ["--snapshot", "before"], 360),
        ("core", python + ["tools/bootstrap_hia.py", "--root", ".toolchain/hepta-core",
                           "--output", "build/core-compiler"], 900),
        ("kernel", python + ["tools/bootstrap_hia_kernel.py", "--root", ".toolchain/hepta-kernel",
                             "--output", "build/kernel-compiler"], 900),
        ("disjoint", python + ["tools/bootstrap_hia_link_disjoint.py", "--root", ".toolchain/hepta-core",
                               "--kernel-compiler-dir", "build/kernel-compiler",
                               "--output", "build/link-disjoint-compiler"], 1800),
        ("prepare", make + ["prepare-task-times-split", variable], 600),
        ("reference-build", make + ["build-task-times-split-reference", variable], 1800),
        ("reference-verify", make + ["verify-task-times-split-reference", variable], 600),
        ("native-build", make + ["build-task-times-split-native", variable], 2400),
        ("native-verify", make + ["verify-task-times-split-native", variable], 600),
        ("native-host", make + ["test-task-times-split", variable], 5400),
        ("saved-replay", make + ["verify-task-times-split-saved", variable], 2400),
        ("summary", self_command + ["--summarize"], 360),
    ]
    report = dict(schema="heptakernel.task-times-split-ci.v1", status="RUNNING",
                  source_commit=os.environ["GITHUB_SHA"],
                  commands=[], errors=[], default_runtime_qualified=False,
                  full_linux_acceptance="HOLD")
    replace_report(report)
    try:
        for name, argv, seconds in stages:
            receipt = run_command(name, argv, seconds)
            report["commands"].append(receipt)
            replace_report(report)
            if receipt["returncode"]:
                raise subprocess.CalledProcessError(receipt["returncode"], receipt["argv"])
    except BaseException:
        report["errors"].append(traceback.format_exc())
    finally:
        if (OUTPUT / "source-before.json").is_file():
            try:
                receipt = run_command("source-after", self_command + ["--snapshot", "after"], 360)
                report["commands"].append(receipt)
                if receipt["returncode"]:
                    raise subprocess.CalledProcessError(receipt["returncode"], receipt["argv"])
            except BaseException:
                report["errors"].append(traceback.format_exc())
        else:
            report["errors"].append("No complete original source-before snapshot exists")
        report["status"] = "FAIL" if report["errors"] else "PASS"
        report["finished_unix_ns"] = time.time_ns()
        replace_report(report)
    assert report["status"] == "PASS", report["errors"]
    assert len(report["commands"]) == len(stages) + 1
    print(json.dumps(dict(status="PASS", source_commit=report["source_commit"],
                          stages=len(report["commands"]), native_entries=1284, split_entries=914,
                          original_reference_entries=370,
                          linux_conversion_function_calls=1780,
                          actual_times_syscalls=0, full_linux_acceptance="HOLD")))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--materialize", action="store_true")
    action.add_argument("--snapshot", choices=("before", "after"))
    action.add_argument("--summarize", action="store_true")
    args = parser.parse_args()
    if args.materialize:
        materialize()
    elif args.snapshot:
        snapshot(args.snapshot)
    elif args.summarize:
        final_summary()
    else:
        run()

if __name__ == "__main__":
    main()
