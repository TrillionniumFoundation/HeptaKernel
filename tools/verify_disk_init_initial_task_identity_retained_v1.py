#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay saved identity-on-getrusage109 regressions without subject execution.

The frozen execution runner stores tuple-valued source transformation recipes
as JSON arrays. This reader compares that complete declaration in strict JSON
form, preserving every scalar, item and key, while retaining the original
source, tool, artifact, provider, clock and complete byte-oracle checks.
"""
from __future__ import annotations
import argparse
import copy
import json
import stat
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved initial-task identity verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import run_disk_init_initial_task_identity_retained_v1 as retained
import run_disk_init_initial_task_identity_runtime_v1 as identity_guests

SCHEMA = retained.SCHEMA + ".independent-saved-replay.v1"
PINNED = {
    "tools/run_disk_init_initial_task_identity_retained_v1.py":
        "fa0bcd09db3b23cad88c8c84eb2e8143edb011b4c3992f37d00f6a7c15181a7e",
    "tools/run_disk_init_initial_task_identity_runtime_v1.py":
        "a5ccc5efe866a0335bee0767493a01c78ca36b540d86be5bb2b55674ac24ee22",
    "tools/disk_init_initial_task_identity_runtime_provider_v1.py":
        "fead10f2a50de6b8d5d4bb9c7539b56d3f82f7fc8441136323e8b02ea3397248",
}
PAIRED_SOURCE_SET_SHA256 = '73a69a88351c74939b75435fb3c6e3adafd912038fafee18c2e604c0293dedf6'
PAIRED_SOURCE_COUNT = 644
RETAINED_SOURCE_COUNT = 665
RETAINED_SOURCE_SET_SHA256 = 'b04bf077b417afb44dd7183aab9139965af331c4c8d2f877041d736501f53052'

DENIED = frozenset((
    "subprocess.Popen", "ctypes.dlopen", "ctypes.dlsym", "os.system",
    "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty",
))


def check_declaration(recorded, current):
    assert type(recorded) is dict and type(current) is dict
    assert retained.canonical_json(recorded) == retained.canonical_json(current), (
        "complete saved source declaration differs")


def check_retained_source_set(report):
    records = report["source_inputs"]
    assert type(records) is dict and len(records) == RETAINED_SOURCE_COUNT
    names = "\n".join(sorted(records)) + "\n"
    assert retained.sha(names.encode()) == RETAINED_SOURCE_SET_SHA256
    for row in records.values():
        assert set(row) == {"path", "bytes", "sha256"}, "retained receipts did not record mode"
    inputs = Path(report["output"]) / "inputs"
    assert inputs.is_dir() and not inputs.is_symlink() and inputs.resolve() == inputs
    captured = set()
    for path in inputs.rglob("*"):
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) or stat.S_ISDIR(mode), ("special captured source", str(path))
        if stat.S_ISREG(mode):
            captured.add(path.relative_to(inputs).as_posix())
    assert captured == set(records), "actual retained inputs directory differs from fixed source set"


def check_snapshot(report):
    """Retain every original check; compare only the declaration as JSON."""
    root = Path(report["output"])
    check_retained_source_set(report)
    check_declaration(report["source_binding"], retained.source_binding())
    for name, row in report["source_inputs"].items():
        assert retained.identity(ROOT / name) == row
        raw = (root / "inputs" / name).read_bytes()
        assert (len(raw), retained.sha(raw)) == (row["bytes"], row["sha256"])
    for row in report["tools"].values():
        assert retained.identity(row["path"]) == row


def check_paired_sources(sources):
    """Bind the exact captured 644 paths, independent of this reader's imports."""
    names = "\n".join(sorted(sources)) + "\n"
    assert len(sources) == PAIRED_SOURCE_COUNT
    assert retained.sha(names.encode()) == PAIRED_SOURCE_SET_SHA256
    for name, row in sources.items():
        assert retained.identity(ROOT / name) == row["original"]
        assert retained.identity(row["saved"]["path"]) == row["saved"]
        assert stat.S_IMODE((ROOT / name).stat().st_mode) == row["mode"]
        assert stat.S_IMODE(Path(row["saved"]["path"]).stat().st_mode) == row["mode"]
        assert row["original"]["sha256"] == row["saved"]["sha256"]


def read_execution(path, view):
    """The frozen load_execution contract with the explicit JSON snapshot gate."""
    path = Path(path).resolve()
    receipt = retained.identity(path)
    report = retained.json_loads(path.read_bytes())
    assert report["schema"] == retained.SCHEMA and report["status"] == "PASS"
    assert Path(report["output"]).resolve() == path.parent
    assert report["build_report"] == view["source_report"]
    assert report["runtime_image"] == view["executable"]["image"]
    assert report["provider_schema"] == retained.provider.SCHEMA
    assert report["native_linked_object_count"] == 109
    assert report["new_provider_preflight_and_final_readback"]
    assert not report["original_main_functions_executed"]
    assert not report["original_validator_functions_replaced"]
    assert not report["original_module_globals_modified"]
    assert report["new_guest_executions"] == len(report["results"]) == report["counts"]["boots"]
    assert retained.identity(report["provider_view"]["path"]) == report["provider_view"]
    assert retained.json_loads(Path(report["provider_view"]["path"]).read_bytes()) == view
    assert (path.parent / "source-runtime-report.json").read_bytes() == Path(
        view["source_report"]["path"]).read_bytes()
    assert retained.identity(report["semantic_replay"]["path"]) == report["semantic_replay"]
    check_snapshot(report)
    retained.verify_artifacts(report)
    for entry in report["results"]:
        assert entry["qemu"] == report["tools"]["qemu"]
    assert retained.identity(path) == receipt
    return report, receipt


def declaration_controls(report):
    original = report["source_binding"]
    current = retained.source_binding()
    check_declaration(original, current)
    controls = []
    for name, index, replacement in (
        ("changed-original-transform-text", 0, "changed preserved source"),
        ("changed-replacement-transform-text", 1, "changed derived source"),
        ("changed-transform-occurrence-count", 2, 2),
    ):
        changed = copy.deepcopy(original)
        row = changed["capture_adapters"]["anon"]["complete_functions_bound"][
            "observe"]["explicit_changes"][0]
        assert type(row) is list and len(row) == 3 and row[index] != replacement
        row[index] = replacement
        try:
            check_declaration(changed, current)
        except AssertionError:
            controls.append(dict(name=name, rejected=True))
        else:
            raise AssertionError(("changed declaration accepted", name))
    assert len(controls) == 3
    return controls


def source_set_controls(report):
    names = sorted(report["source_inputs"])
    first = names[0]
    extra = "tests/__invalid_initial_task_identity_saved_source__.py"
    assert extra not in report["source_inputs"]
    controls = []
    for name in (
        "deleted-retained-source-path", "added-retained-source-path",
        "replaced-retained-source-path", "changed-retained-source-sha256",
    ):
        changed = copy.deepcopy(report)
        records = changed["source_inputs"]
        if name == "deleted-retained-source-path":
            del records[first]
        elif name == "added-retained-source-path":
            records[extra] = copy.deepcopy(records[first])
        elif name == "replaced-retained-source-path":
            records[extra] = records.pop(first)
        else:
            assert records[first]["sha256"] != "0" * 64
            records[first]["sha256"] = "0" * 64
        try:
            check_snapshot(changed)
        except AssertionError:
            controls.append(dict(name=name, rejected=True))
        else:
            raise AssertionError(("changed retained source declaration accepted", name))
    assert len(controls) == 4
    return controls


def verify(execution, identity_execution, output):
    attempts = []

    def deny(event, args):
        if event in DENIED:
            attempts.append(event)
            raise AssertionError("Saved identity replay forbids execution: " + event)

    sys.addaudithook(deny)
    own_source = retained.identity(Path(__file__).resolve())
    pins = {}
    for name, digest in PINNED.items():
        pins[name] = retained.identity(ROOT / name)
        assert pins[name]["sha256"] == digest, ("frozen consumer drift", name)
    original_functions = retained.functions()
    paired_path = Path(identity_execution).resolve()
    paired_receipt = retained.identity(paired_path)
    paired = retained.json_loads(paired_path.read_bytes())
    assert paired["schema"] == identity_guests.SCHEMA and paired["status"] == "PASS"
    assert paired["new_guest_executions"] == 4 and paired["semantic_negative_controls"] == 17
    assert paired["no_default_runtime_switch"] and paired["full_linux_acceptance"] == "HOLD"
    check_paired_sources(paired["sources"])
    identity_guests.check_artifacts(Path(paired["output"]), paired["artifacts"])
    for row in paired["tools"].values():
        assert retained.identity(row["path"]) == row
    view, baseline = identity_guests.validate_saved_views(paired)
    assert (view["native_linked_object_count"], baseline["native_linked_object_count"]) == (109, 108)
    report, receipt = read_execution(execution, view)
    assert report["complete_production_matrix_qualified"]
    assert report["original_functions_unchanged"] and report["all_captured_cases_semantically_replayed"]
    assert report["new_guest_executions"] == 24
    output = Path(output).resolve()
    assert not output.is_relative_to(Path(report["output"]).resolve())
    assert not output.is_relative_to(Path(paired["output"]).resolve())
    output.mkdir(parents=True, exist_ok=False)
    rows = [
        retained.replay_case(row, view, output / "semantic-replay" / row["suite"] / row["case"]["name"])
        for row in report["results"]
    ]
    counts = retained.totals(rows, complete=True)
    assert counts == report["counts"] and counts["actual_syscalls"] == counts["completed_returns"] == 696
    old = retained.json_loads(Path(report["semantic_replay"]["path"]).read_bytes())
    assert old["status"] == "PASS" and old["counts"] == counts
    assert old["new_guest_executions"] == old["new_native_subject_calls"] == old["new_compiler_invocations"] == 0
    assert retained.canonical_json(rows) == retained.canonical_json(old["results"])
    controls = declaration_controls(report)
    inventory_controls = source_set_controls(report)
    check_snapshot(report)
    retained.verify_artifacts(report)
    check_paired_sources(paired["sources"])
    identity_guests.check_artifacts(Path(paired["output"]), paired["artifacts"])
    assert retained.identity(execution) == receipt
    assert retained.identity(paired_path) == paired_receipt
    assert retained.functions() == original_functions
    assert retained.identity(Path(__file__).resolve()) == own_source
    assert attempts == []
    result = dict(
        schema=SCHEMA, status="PASS", execution_report=receipt,
        paired_identity_execution_report=paired_receipt, saved_reader=own_source,
        frozen_consumer_sources=pins, complete_source_declaration_compared_as_json=True,
        paired_captured_source_paths=PAIRED_SOURCE_COUNT,
        paired_captured_source_paths_sha256=PAIRED_SOURCE_SET_SHA256,
        declaration_negative_controls=controls, retained_source_negative_controls=inventory_controls,
        retained_captured_source_paths=RETAINED_SOURCE_COUNT,
        retained_captured_source_paths_sha256=RETAINED_SOURCE_SET_SHA256,
        retained_inputs_directory_exact=True, retained_original_source_mode_receipts=False,
        original_functions_unchanged=True,
        both_original_provider_views_and_execution_clock_rebound=True,
        strict_native_graph_rebuilt=False, all_subprocess_creation_forbidden=True,
        prohibited_execution_attempts=attempts, new_guest_executions=0,
        new_native_subject_calls=0, new_compiler_invocations=0,
        counts=counts, results=rows,
    )
    retained.save(output / "report.json", result)
    assert retained.identity(execution) == receipt
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execution", type=Path, required=True)
    parser.add_argument("--identity-execution", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.execution.resolve(), args.identity_execution.resolve(), args.output)
    print(json.dumps(dict(
        schema=result["schema"], status=result["status"], saved_guests=result["counts"]["boots"],
        saved_syscalls=result["counts"]["actual_syscalls"],
        declaration_negative_controls=len(result["declaration_negative_controls"]),
        retained_source_negative_controls=len(result["retained_source_negative_controls"]),
        new_guest_executions=0, new_native_subject_calls=0, new_compiler_invocations=0,
    ), sort_keys=True))


if __name__ == "__main__":
    main()
