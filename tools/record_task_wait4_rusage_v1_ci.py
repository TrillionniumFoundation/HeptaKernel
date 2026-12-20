#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete wait4/rusage observations and bind the v1 graph to CI HEAD."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Wait4/rusage CI checks require assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import task_wait4_rusage_step_build_support as native
import test_task_wait4_rusage_step as host

WORKFLOW = ROOT / ".github/workflows/native-task-wait4-rusage-v1.yml"
DOC = ROOT / "docs/native-task-wait4-rusage-v1-ci.md"
CAMPAIGN_BYTES = 28969355
CAMPAIGN_SHA256 = "9bfdde0e6ada7bc8a698580d8c1e6c8a94067eb5b764281f185857a45f3c1d49"


def checkout_sources(paths, expected):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    assert expected and head == expected
    assert subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all", "-z"], cwd=ROOT) == b""
    names = sorted(str(path.relative_to(ROOT)) for path in paths)
    records = subprocess.check_output(["git", "ls-tree", "-rz", head, "--", *names], cwd=ROOT)
    blobs = {}
    for record in records.split(b"\0"):
        if not record:
            continue
        header, name = record.split(b"\t", 1)
        mode, kind, blob = header.decode().split()
        assert kind == "blob" and mode in ("100644", "100755")
        blobs[name.decode()] = (mode, blob)
    assert set(blobs) == set(names)
    results = {}
    for name, (mode, blob) in sorted(blobs.items()):
        path = ROOT / name
        assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(ROOT)
        raw = path.read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        assert actual == blob, name
        assert bool(path.stat().st_mode & 0o111) == (mode == "100755"), name
        results[name] = dict(mode=mode, git_blob=blob, bytes=len(raw), sha256=native.sha(raw))
    return results


def record(prepared_path, native_path, host_path, execution_commit_file, output):
    prepared_path, native_path, host_path, execution_commit_file, output = map(
        lambda path: Path(path).resolve(),
        (prepared_path, native_path, host_path, execution_commit_file, output))
    expected = os.environ.get("GITHUB_SHA")
    execution_commit_raw = execution_commit_file.read_bytes()
    execution_commit = execution_commit_raw.decode("ascii").strip()
    assert expected and execution_commit == expected, "Execution commit differs from the current CI checkout"
    paths = set(native.source_paths()) | {Path(__file__).resolve(), WORKFLOW, DOC}
    source_before = checkout_sources(paths, expected)
    reports_before = {str(path): native.identity(path) for path in (prepared_path, native_path, host_path)}
    prepared = json.loads(prepared_path.read_bytes())
    built = json.loads(native_path.read_bytes())
    assert prepared["schema"] == host.SCHEMA and prepared["status"] == "PREPARED"
    assert prepared_path == Path(prepared["output"]) / "report.json"
    assert prepared["subject_entry_calls"] == 0
    assert prepared["native_library_loaded"] is prepared["host_runtime_qualified"] is False
    assert built["schema"] == native.SCHEMA and built["status"] == "COMPILED"
    assert built["control"] is None and built["subject_entry_calls"] == 0

    # This is a separate process from the host execution. The original verifier
    # rereads every source, complete object, loaded-text receipt, guard, returned
    # byte, counter transition and all 7,832 journal records without new calls.
    observed = host.verify_saved(host_path)
    assert observed["native_reports"]["production"] == native.identity(native_path)
    assert prepared["binding"] == built["binding"] == observed["binding"] == native.source_binding()
    assert prepared["source_inputs"] == built["source_inputs"] == observed["source_inputs"]
    assert prepared["source_check"] == native.verify_inputs(prepared["output"], prepared["source_inputs"])
    assert prepared["totals"] == observed["totals"]
    assert prepared["python"] == observed["python"] == native.identity(Path(sys.executable))
    assert prepared["campaign"] == native.identity(prepared["campaign"]["path"])
    assert Path(prepared["campaign"]["path"]).read_bytes() == Path(observed["campaign"]["path"]).read_bytes()
    assert (observed["campaign"]["bytes"], observed["campaign"]["sha256"]) == (CAMPAIGN_BYTES, CAMPAIGN_SHA256)
    totals = observed["totals"]
    assert totals["entries"] == observed["subject_entry_calls"] == 1958
    assert totals["by_operation"] == host.EXPECTED_COUNTS
    assert totals["journal_records"] == 7832 and totals["entry_source_checks"] == 3916
    assert observed["verification"]["production_entries"] == 1926
    assert observed["verification"]["controlled_entries"] == 32
    for value in (prepared, observed):
        for name, expected_value in host.scope().items():
            assert value[name] == expected_value, name
    assert (built["object_count"], built["record_count"], built["export_count"],
            built["external_relocations"], built["metadata_bytes"]) == (4, 14, 9, 5, 4608)
    assert built["completed_source_pairs"] == 4 and built["completed_source_compiles"] == 8
    provider = built["binding"]["historical_provider_graph"]
    assert provider["status"] == "PASS" and provider["original_step_contract_unchanged"] is True
    assert provider["qualification_transferred_to_new_owner"] is False
    assert built["objects"]["owner"]["object_sha256"] == native.planner.PROVIDER_OBJECT_SHA256
    assert built["objects"]["owner"]["text_sha256"] == native.planner.PROVIDER_TEXT_SHA256
    bounds = built["stack"]
    assert (bounds["fixed_stack_bytes"], bounds["minimum_capacity_multiple"],
            bounds["additional_reserve_bytes"]) == (65536, 3, 4096)
    assert set(bounds["exports"]) == set(native.EXPORTS)
    assert bounds["required_stack_bytes"] <= bounds["fixed_stack_bytes"]
    source_after = checkout_sources(paths, expected)
    assert source_after == source_before
    for path, before in reports_before.items():
        assert native.identity(path) == before
    assert execution_commit_file.read_bytes() == execution_commit_raw

    result = dict(schema="heptakernel.task-wait4-rusage-v1-ci.v1", status="PASS",
                  source_commit=expected, execution_source_commit=execution_commit,
                  execution_commit_file=native.identity(execution_commit_file), complete_source_inputs=source_after,
                  subject_source_count=len(observed["source_inputs"]),
                  complete_ci_source_count=len(source_after), exact_checkout_bound=True,
                  prepared_report=native.identity(prepared_path), native_report=native.identity(native_path),
                  host_report=native.identity(host_path), historical_provider_graph=provider,
                  graph=dict(objects=4, abi_records=14, exports=9, external_relocations=5, metadata_bytes=4608),
                  standalone_stack=bounds, subject_entries=1958, production_entries=1926,
                  controlled_entries=32, by_operation=totals["by_operation"],
                  original_campaign_preserved=True, campaign_bytes=CAMPAIGN_BYTES,
                  campaign_sha256=CAMPAIGN_SHA256,
                  journal_records=7832, entry_source_checks=3916,
                  complete_saved_replay=True, new_subject_entries_during_replay=0,
                  component_host_qualified=True, qualification_transferred_to_new_owner=False,
                  runtime_qualified=False, **host.scope())
    output.mkdir(parents=True, exist_ok=False)
    (output / "execution-source-commit.txt").write_bytes(execution_commit_raw)
    for name, row in source_after.items():
        raw = (ROOT / name).read_bytes()
        assert native.sha(raw) == row["sha256"] and len(raw) == row["bytes"]
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    native.write_json(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("prepared-report", "native-report", "host-report", "execution-commit-file", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    result = record(args.prepared_report, args.native_report, args.host_report, args.execution_commit_file, args.output)
    print(json.dumps({key: result[key] for key in (
        "status", "source_commit", "exact_checkout_bound", "subject_source_count",
        "complete_ci_source_count", "subject_entries", "production_entries", "controlled_entries",
        "complete_saved_replay", "new_subject_entries_during_replay", "component_host_qualified",
        "actual_wait4_calls", "guest_executions", "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
