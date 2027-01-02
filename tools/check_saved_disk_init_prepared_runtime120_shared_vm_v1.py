#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the fresh120 shared-VM 35 guests and the original 19 byte controls."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fresh shared-VM saved checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
def _load_source_provider():
    """Bootstrap the new provider from .py, without consulting import caches."""
    import hashlib as _hashlib
    import stat as _stat
    import types as _types
    name = "disk_init_prepared_runtime120_heap_provider_v1"
    path = ROOT / "tools" / (name + ".py")
    existing = sys.modules.get(name)
    if existing is not None:
        assert Path(existing.__file__) == path
        existing.SOURCE_IMPORTS.verify_loaded()
        assert name in existing.SOURCE_IMPORTS.loaded
        return existing
    assert path == path.resolve(strict=True)
    before = path.stat()
    assert _stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    row = dict(path=str(path), bytes=len(raw), sha256=_hashlib.sha256(raw).hexdigest(),
               mode=_stat.S_IMODE(before.st_mode))
    after = path.stat()
    assert len(raw) == before.st_size
    assert all(getattr(before, key) == getattr(after, key) for key in
               ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns"))
    module = _types.ModuleType(name)
    module.__file__, module.__package__, module.__cached__ = str(path), "", None
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), module.__dict__)
        assert module.identity(path, mode=True) == row
        module.SOURCE_IMPORTS.record(name, row)
    except BaseException:
        del sys.modules[name]
        raise
    return module

provider = _load_source_provider()
import run_disk_init_prepared_runtime120_shared_vm_guest_v1 as campaign

SCHEMA = "heptakernel.prepared-runtime120-fresh-shared-vm-saved.v1"
CONTROL_NAMES = (
    "prepared-policy", "prepared-capture", "official-heap-frame", "official-heap-generation",
    "allocator-metadata", "private-publish-root", "zeroed-physical-heap", "returned-user-register",
    "retained-VFS-state", "retained-device-DMA", "immutable-native-code", "nonleaf-dirty-forbidden",
    "absent-user-leaf-AD-forbidden", "copy-guard-wrong-physical-page",
    "retired-loader-leaf-AD-forbidden", "heap-leaf-wrong-backing",
    "allowed-nonleaf-access", "allowed-present-heap-AD", "early-refusal-prepared-private-state")
ALLOWED_AD_CONTROLS = frozenset(("allowed-nonleaf-access", "allowed-present-heap-AD"))

CONTROL_WORDS = {
    "prepared-policy": (1, 1), "prepared-capture": (1, 1),
    "official-heap-frame": (8, 4096), "official-heap-generation": (8, 1),
    "allocator-metadata": (1, 1), "private-publish-root": (8, 4096),
    "zeroed-physical-heap": (1, 1), "returned-user-register": (1, 1),
    "retained-VFS-state": (1, 1), "retained-device-DMA": (1, 1),
    "immutable-native-code": (1, 1), "nonleaf-dirty-forbidden": (8, 64),
    "absent-user-leaf-AD-forbidden": (8, 32),
    "copy-guard-wrong-physical-page": (8, 4096),
    "retired-loader-leaf-AD-forbidden": (8, 32), "heap-leaf-wrong-backing": (8, 4096),
    "allowed-nonleaf-access": (8, 32), "allowed-present-heap-AD": (8, 96),
    "early-refusal-prepared-private-state": (1, 1)}
assert tuple(CONTROL_WORDS) == CONTROL_NAMES

def validate_controls(rows):
    assert [row["name"] for row in rows] == list(CONTROL_NAMES)
    for row in rows:
        wanted = row["name"] in ALLOWED_AD_CONTROLS
        assert type(row["accepted"]) is bool and row["accepted"] is wanted
        assert type(row["expected_accepted"]) is bool and row["expected_accepted"] is wanted
        assert row["original_bytes_unchanged"] is True
        assert type(row["guest_executions"]) is int and row["guest_executions"] == 0
        width, mask = CONTROL_WORDS[row["name"]]
        assert type(row["width"]) is int and row["width"] == width
        assert type(row["offset"]) is int and row["offset"] >= 0
        for key in ("old", "new"):
            assert type(row[key]) is int and 0 <= row[key] < (1 << (8 * width))
        assert row["old"] ^ row["new"] == mask
        if wanted:
            assert row["error"] is None
        else:
            assert type(row["error"]) is str
    assert sum(not row["accepted"] for row in rows) == 17
    assert sum(row["accepted"] for row in rows) == 2

def verify_control_artifact(row):
    """Require the exact one-word mutation, including every unaffected byte."""
    original, changed = Path(row["original"]["path"]), Path(row["changed"]["path"])
    assert original != changed
    assert campaign.identity(original) == row["original"]
    assert campaign.identity(changed) == row["changed"]
    before, after = original.read_bytes(), changed.read_bytes()
    assert len(before) == len(after) == row["original"]["bytes"] == row["changed"]["bytes"]
    width, mask = CONTROL_WORDS[row["name"]]
    offset = row["offset"]
    assert type(offset) is int and 0 <= offset and offset + width <= len(before)
    assert row["width"] == width
    old = int.from_bytes(before[offset:offset + width], "little")
    assert row["old"] == old and row["new"] == old ^ mask
    expected = bytearray(before)
    expected[offset:offset + width] = (old ^ mask).to_bytes(width, "little")
    assert after == expected, "mutation changed a byte outside the exact original control"
    assert campaign.identity(original) == row["original"]
    assert campaign.identity(changed) == row["changed"]


def controls_with_entry_witness(report, output):
    assert sys.getprofile() is None
    observer = campaign.original.observer.observe
    code = observer.__code__
    entries = []
    def observe_entry(frame, event, argument):
        if event == "call" and frame.f_code is code:
            destination = Path(frame.f_locals["output"])
            assert destination.parent == output
            entries.append(destination.name)
    sys.setprofile(observe_entry)
    try:
        rows = campaign.original_saved.controls(campaign.original, report, output)
    finally:
        sys.setprofile(None)
    assert campaign.original.observer.observe is observer and observer.__code__ is code
    assert entries == list(CONTROL_NAMES), ("each original byte control must enter the original observer once", entries)
    validate_controls(rows)
    for row in rows:
        verify_control_artifact(row)
    return dict(status="CONTROLS_PASS", controls=rows, original_observer_entries=entries,
        rejected_controls=17, accepted_hardware_ad_controls=2, semantic_controls=19,
        original_control_function_used=True, original_function_objects_replaced=False,
        original_module_globals_replaced=False, new_guest_executions=0)

def run(args):
    path = Path(args.report).resolve(strict=True)
    original_identity = campaign.identity(path)
    report = campaign.read(path)
    output = campaign.common.safe_output(Path(args.output).absolute(), (
        Path(report["output"]), *campaign.provider.protected_inputs(
            Path(report["build_report"]["path"]), Path(report["saved_admission"]["path"])),
        Path(report["qemu_qualification"]["runtime"])))
    output.mkdir(mode=0o700)
    guard = campaign.common.ExecutionGuard().install()
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), original_report=original_identity,
        new_guest_executions=0, new_hia_compiler_invocations=0,
        new_native_subject_calls=0, new_native_gate_calls=0,
        prepared_campaign_complete=False, fresh_prepared_shared_vm_qualified=False,
        full_linux_acceptance="HOLD", **{key: False for key in campaign.SCOPE_FALSE})
    campaign.save(output / "report.json", result)
    try:
        result["saved_replay"] = campaign.read_saved(path, output / "observations", guard)
        result["control_observations"] = controls_with_entry_witness(report, output / "controls")
        campaign.verify_inputs(report)
        assert campaign.provider.build_view(Path(report["build_report"]["path"]),
            Path(report["saved_admission"]["path"]), guard) == report["view"]
        for case in report["results"]:
            assert campaign.case_evidence(case, report) == report["case_evidence"][case["case"]["name"]]
        assert campaign.identity(path) == original_identity
        result["controller_execution"] = campaign.common.verify_replay_controller(guard, expected_metadata=3)
        result.update(status="SAVED_REPLAY_PASS", replayed_guests=35, positive_guests=27,
            refusal_guests=8, completed_returns=372, rejected_controls=17,
            accepted_hardware_ad_controls=2, semantic_controls=19,
            original_report_unchanged=True, all_original_case_evidence_unchanged=True,
            metadata_python_launch_requests=3, full_admission_data_readbacks=3,
            prepared_campaign_complete=True, fresh_prepared_shared_vm_qualified=True,
            original_complete_observer_used=True, original_control_function_used=True)
    except BaseException as error:
        result["error"] = repr(error)
        (output / "failure.txt").write_text(traceback.format_exc())
        raise
    finally:
        result["controller_execution"] = guard.snapshot()
        campaign.save(output / "report.json", result)
    return result

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    result = run(parser.parse_args(argv))
    print(json.dumps({key: result[key] for key in
        ("schema", "status", "replayed_guests", "completed_returns", "rejected_controls",
         "accepted_hardware_ad_controls", "metadata_python_launch_requests")}, sort_keys=True))

if __name__ == "__main__":
    main()
