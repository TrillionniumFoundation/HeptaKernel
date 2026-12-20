#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the exact accounting import without running a compiler or native entry."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Accounting integration checks require assertions")

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "compatibility/task-accounting-main-integration.json"
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]


def identity(raw: bytes):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def check_identity(raw, expected):
    actual = identity(raw)
    assert all(actual[key] == expected[key] for key in actual), (actual, expected)
    return actual


def check():
    manifest = json.loads(MANIFEST.read_bytes())
    assert manifest["schema"] == "heptakernel.task-accounting-main-integration.v1"
    imported = {}
    for name, expected in manifest["imports"].items():
        path = ROOT / name
        assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT)
        imported[name] = check_identity(path.read_bytes(), expected)
        assert bool(path.stat().st_mode & 0o111) == (expected["mode"] == "100755"), name
    assert len(imported) == 51

    protected = {}
    for name, expected in manifest["protected_originals"].items():
        protected[name] = check_identity((ROOT / name).read_bytes(), expected)
    assert set(protected) == {"tools/check_disk_init_boot_stack.py"}

    # Reconstruct the entire original workflow, including every original job
    # body, timeout, shell command, checkout pin, count and final success gate.
    workflow = manifest["workflow"]
    current_workflow = (ROOT / workflow["path"]).read_bytes()
    reconstructed = current_workflow.decode()
    for replacement in reversed(workflow["forward_replacements"]):
        assert reconstructed.count(replacement["after"]) == 1
        reconstructed = reconstructed.replace(replacement["after"], replacement["before"], 1)
    original_workflow = check_identity(reconstructed.encode(), workflow["original"])

    make = (ROOT / "Makefile").read_bytes()
    suffix = manifest["makefile"]["append"].encode()
    assert make.endswith(suffix) and make.count(suffix) == 1
    original_make = check_identity(make[:-len(suffix)], manifest["makefile"]["base"])

    import task_cputime_values_build_support as cpu
    import task_rusage_values_build_support as usage
    import task_rusage_adjusted_snapshot_build_support as snapshot
    bindings = {}
    paths = {MANIFEST, Path(__file__).resolve(), ROOT / workflow["path"], ROOT / "Makefile"}
    for name, module in (("cputime_values", cpu), ("rusage_values", usage),
                         ("adjusted_snapshot", snapshot)):
        result = module.source_binding()
        closure = module.source_paths()
        paths.update(closure)
        bindings[name] = dict(source_files=len(closure), expected_records=result["expected_records"],
                              metadata_bytes=result["metadata_bytes"], source_binding="PASS")
    assert manifest["original_subject_entries"] == dict(cputime_values=323, adjusted_snapshot=209)
    assert manifest["native_entries_added_by_integration"] == 0
    assert manifest["guest_executions_added_by_integration"] == 0
    assert manifest["runtime_qualified"] is False and manifest["full_linux_acceptance"] == "HOLD"

    # CI additionally binds the new integration gate and the complete ordinary
    # accounting closure to its actual checkout. Local source checks can run
    # before a commit; they never describe a dirty tree as a frozen checkout.
    expected_commit = os.environ.get("GITHUB_SHA")
    actual_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    git_bound = False
    if expected_commit:
        assert actual_commit == expected_commit
        names = sorted(str(path.relative_to(ROOT)) for path in paths)
        records = subprocess.check_output(["git", "ls-tree", "-rz", actual_commit, "--", *names], cwd=ROOT)
        blobs = {}
        for record in records.split(b"\0"):
            if not record:
                continue
            header, name = record.split(b"\t", 1)
            mode, kind, blob = header.decode().split()
            assert kind == "blob" and mode in ("100644", "100755")
            blobs[name.decode()] = blob
        assert set(blobs) == set(names)
        for name in names:
            assert identity((ROOT / name).read_bytes())["git_blob"] == blobs[name], name
        git_bound = True

    return dict(schema="heptakernel.task-accounting-main-integration-check.v1", status="PASS",
                base=manifest["main_base"], observed_head=actual_commit,
                exact_checkout_bound=git_bound, imported_files=imported,
                original_workflow_reconstructed=original_workflow,
                original_makefile_preserved=original_make, protected_originals=protected,
                source_bindings=bindings, complete_source_closure=len(paths),
                retained_historical_subject_entries=532, additional_subject_entries=0,
                additional_compiler_executions=0, additional_guest_executions=0,
                runtime_qualified=False, full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = check()
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    print(json.dumps({key: result[key] for key in (
        "status", "observed_head", "exact_checkout_bound", "complete_source_closure",
        "retained_historical_subject_entries", "additional_subject_entries",
        "additional_compiler_executions", "additional_guest_executions",
        "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
