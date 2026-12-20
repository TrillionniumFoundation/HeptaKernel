#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve the exact historical accounting gate across named runtime additions."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Accounting integration checks require assertions")

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "compatibility/task-accounting-runtime102-integration.json"
HISTORICAL_CHECKER = "tools/check_task_accounting_main_integration.py"
HISTORICAL_MANIFEST = "compatibility/task-accounting-main-integration.json"
HISTORICAL_HASHES = {
    HISTORICAL_CHECKER: "3be61048f30ee0e81e8351460c4d161aa263e10d74cf12da377bc299a42f660d",
    HISTORICAL_MANIFEST: "747c73d057ece366c44bab87791e42bf6a998dd014687b5fb1e3d50ba4f830ba",
}
READ_PROJECTIONS = (
    ('    current_workflow = (ROOT / workflow["path"]).read_bytes()\n',
     '    current_workflow = _project_workflow((ROOT / workflow["path"]).read_bytes())\n'),
    ('    make = (ROOT / "Makefile").read_bytes()\n',
     '    make = _project_makefile((ROOT / "Makefile").read_bytes())\n'),
)


def identity(raw: bytes):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def check_identity(raw, expected):
    actual = identity(raw)
    assert all(actual[key] == expected[key] for key in actual), (actual, expected)
    return actual


def read_source(root, name):
    path = root / name
    assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root), name
    return path.read_bytes()


def restore_file(current, contract):
    """Reverse exactly enumerated additions, then recover every historical byte."""
    check_identity(current, contract["current"])
    restored = current.decode("utf-8")
    for replacement in reversed(contract["forward_replacements"]):
        assert replacement["occurrences"] == 1
        assert restored.count(replacement["after"]) == 1
        restored = restored.replace(replacement["after"], replacement["before"], 1)
    restored = restored.encode("utf-8")
    check_identity(restored, contract["historical"])
    replayed = restored.decode("utf-8")
    for replacement in contract["forward_replacements"]:
        assert replayed.count(replacement["before"]) == 1
        replayed = replayed.replace(replacement["before"], replacement["after"], 1)
    assert replayed.encode("utf-8") == current
    return restored


def projected_gate(original):
    """Adapt only two file reads; all original assertions and calls remain exact."""
    assert identity(original)["sha256"] == HISTORICAL_HASHES[HISTORICAL_CHECKER]
    projected = original.decode("utf-8")
    for before, after in READ_PROJECTIONS:
        assert projected.count(before) == 1
        projected = projected.replace(before, after, 1)
    restored = projected
    for before, after in reversed(READ_PROJECTIONS):
        assert restored.count(after) == 1
        restored = restored.replace(after, before, 1)
    assert restored.encode("utf-8") == original
    return projected


def bind_current_checkout(names):
    expected = os.environ.get("GITHUB_SHA")
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if not expected:
        return actual, False
    assert actual == expected
    records = subprocess.check_output(["git", "ls-tree", "-rz", actual, "--", *sorted(names)], cwd=ROOT)
    blobs = {}
    for record in records.split(b"\0"):
        if not record:
            continue
        header, name = record.split(b"\t", 1)
        mode, kind, blob = header.decode().split()
        assert kind == "blob" and mode in ("100644", "100755")
        blobs[name.decode()] = (mode, blob)
    assert set(blobs) == set(names)
    for name, (mode, blob) in blobs.items():
        assert identity(read_source(ROOT, name))["git_blob"] == blob, name
        assert bool((ROOT / name).stat().st_mode & 0o111) == (mode == "100755"), name
    return actual, True


def check():
    manifest_raw = read_source(ROOT, MANIFEST)
    manifest = json.loads(manifest_raw)
    assert manifest["schema"] == "heptakernel.task-accounting-runtime102-integration.v1"
    assert manifest["historical_imported_files"] == 51
    assert manifest["historical_source_closure"] == 97
    assert manifest["additional_subject_entries"] == manifest["additional_guest_executions"] == 0
    assert manifest["runtime_qualified"] is False and manifest["full_linux_acceptance"] == "HOLD"
    originals = {name: read_source(ROOT, name) for name in HISTORICAL_HASHES}
    assert set(manifest["historical_files"]) == set(HISTORICAL_HASHES)
    for name, raw in originals.items():
        assert identity(raw)["sha256"] == HISTORICAL_HASHES[name], name
        check_identity(raw, manifest["historical_files"][name])
    assert manifest["makefile"]["path"] == "Makefile"
    assert manifest["workflow"]["path"] == ".github/workflows/native-task-accounting-values.yml"
    current = {key: read_source(ROOT, manifest[key]["path"]) for key in ("makefile", "workflow")}
    restored = {key: restore_file(current[key], manifest[key]) for key in current}

    # Run every original check. Only two byte inputs are projected; all 51
    # import checks, the 97-file closure, provider and actual Git bindings stay.
    module = types.ModuleType("preserved_task_accounting_main_gate")
    module.__file__ = str(ROOT / HISTORICAL_CHECKER)
    module._project_makefile = lambda raw: restore_file(raw, manifest["makefile"])
    module._project_workflow = lambda raw: restore_file(raw, manifest["workflow"])
    exec(compile(projected_gate(originals[HISTORICAL_CHECKER]), module.__file__, "exec"), module.__dict__)
    historical = module.check()
    assert historical["status"] == "PASS"
    assert len(historical["imported_files"]) == 51
    assert historical["complete_source_closure"] == 97
    assert historical["retained_historical_subject_entries"] == 532
    assert historical["additional_subject_entries"] == historical["additional_compiler_executions"] == 0
    assert historical["additional_guest_executions"] == 0
    assert historical["runtime_qualified"] is False and historical["full_linux_acceptance"] == "HOLD"

    added = manifest["additional_source_files"]
    assert added == ["tools/check_task_accounting_runtime102_integration.py", MANIFEST,
                     "tools/task_accounting_runtime102.mk", "tests/test_task_accounting_runtime102_integration.py",
                     "docs/task-accounting-runtime102-integration.md"]
    added_raw = {name: read_source(ROOT, name) for name in added}
    actual, bound = bind_current_checkout(added)
    assert historical["observed_head"] == actual and historical["exact_checkout_bound"] == bound
    for name, raw in {**originals, **added_raw, MANIFEST: manifest_raw}.items():
        assert read_source(ROOT, name) == raw
    for key in current:
        assert read_source(ROOT, manifest[key]["path"]) == current[key]

    return dict(schema="heptakernel.task-accounting-runtime102-integration-check.v1", status="PASS",
                observed_head=actual, exact_checkout_bound=bound, historical_gate=historical,
                historical_checker_and_manifest_unchanged=True,
                projected_historical_file_reads=2, removed_historical_checks=0,
                projections={key: dict(current=identity(current[key]), historical=identity(restored[key]),
                                       roundtrip_exact=True) for key in current},
                additional_source_inputs={name: identity(raw) for name, raw in added_raw.items()},
                historical_source_closure=97, complete_source_closure=102,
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
        "status", "observed_head", "exact_checkout_bound", "historical_source_closure",
        "complete_source_closure", "retained_historical_subject_entries", "additional_subject_entries",
        "additional_compiler_executions", "additional_guest_executions", "runtime_qualified",
        "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
