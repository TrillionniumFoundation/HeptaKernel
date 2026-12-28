#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""An explicit 102-object provider for the pre-user-entry HIA configuration.

This view has its own schema. It is never passed to the retained runtime101
validator or written over any baseline report. Existing run_case and read-only
observer functions only consume the actual image and physical-binding fields.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Configuration runtime provider requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_anon_config_runtime_v1 as composition

SCHEMA = "heptakernel.disk-init-anon-config-runtime-provider.v1"
PROVIDER = "pre-entry-anon-config-102"
EXPORT = "native_disk_init_anon_config"


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def verify(path):
    """Revalidate the new composition, then expose a distinctly named view."""
    path = Path(path).resolve()
    before = identity(path)
    verifier = composition.original.verify_runtime
    built = composition.verify(path)
    assert built["schema"] == composition.SCHEMA and built["status"] == "BUILT"
    assert built["native_linked_object_count"] == 102
    assert built["runtime_qualified"] is False and built["guest_executions"] == 0
    assert built["default_runtime_installed"] is False
    assert identity(path) == before
    assert composition.original.verify_runtime is verifier

    baseline_row = built["baseline_report"]
    assert identity(baseline_row["path"]) == baseline_row
    baseline = json.loads(Path(baseline_row["path"]).read_bytes())
    retained = baseline["native"]
    assert baseline["native_linked_object_count"] == retained["linked_object_count"] == 101
    assert retained["preserved_vm_runtime_native"]["linked_object_count"] == 64
    assert retained["vm_frame"]["binding"]["contract"]["vm_numbers"] == [9, 10, 11]
    assert "native_disk_init_vm_frame" in retained["vm_frame"]["exports"]

    inventory = built["inventory_extension"]
    assert inventory["current_native_objects"] == 102
    assert inventory["original_native_objects"] == 101 and inventory["added_native_objects"] == 1
    paths, digests = inventory["object_paths"], inventory["object_sha256"]
    assert len(paths) == len(set(paths)) == len(digests) == 102
    assert paths[:101] == retained["object_paths"] and digests[:101] == retained["object_sha256"]
    assert inventory["appended_export"] == EXPORT and inventory["appended_index"] == 101
    executable = built["executable"]
    proof = executable["executable_binding"]
    assert proof["total_native_object_count"] == 102
    assert len(proof["images"]) == 2 and [r["bits"] for r in proof["images"]] == [64, 32]
    assert all(len(r["native"]) == 102 for r in proof["images"])
    assert proof["images"][0]["native"] == proof["images"][1]["native"]
    assert [row["object_sha256"] for row in proof["images"][0]["native"]] == digests

    physical = built["proofs"]["physical_binding"]
    config = built["proofs"]["configuration_binding"]
    symbols = physical["symbols"]
    assert config["root_bytes"] == [65600, 8, 32]
    assert config["phase_pointer"] == "runtime_state+16"
    assert config["phase_at_image_load"] == 0 and config["phase_required_at_call"] == 8
    assert config["initial_header_zero"] and config["full64_refusal_guard"]
    assert config["actual_pt_load_bytes_checked"] and config["actual_linked_pointer_identity_bound"]
    assert config["native_configuration_object_binding_required"]
    assert config["native_configuration_stack_bound_required"]
    assert config["runtime_execution_qualified"] is False
    for name in (EXPORT, "native_disk_init_usercopy_frame", "native_disk_init_usercopy"):
        assert name in symbols
    for key in ("boot_stack_proof", "fault_stack_proof", "syscall_exit_stack_proof", "callback_finish_stack_proof"):
        row = built["proofs"][key]
        assert row["status"] == "PASS" and row["native_regions"] == 102
        assert row["required_stack_bytes"] <= row["configured_stack_bytes"]

    view = dict(
        schema=SCHEMA, provider=PROVIDER, status="BUILT",
        runtime_qualified=False, native_linked_object_count=102,
        source_report=before, retained_baseline_report=baseline_row,
        component_report=built["component_report"],
        component_saved_replay=built["component_saved_replay"],
        executable=executable, physical_binding=physical,
        configuration_binding=config, stack_proofs={key: built["proofs"][key] for key in
            ("boot_stack_proof", "fault_stack_proof", "syscall_exit_stack_proof", "callback_finish_stack_proof")},
        image_frozen_monotonic_ns=executable["image_frozen_monotonic_ns"],
        artifact_manifest=built["artifact_manifest"], source_inputs=built["source_inputs"],
        native=dict(schema=SCHEMA + ".inventory", linked_object_count=102,
            object_paths=paths, object_sha256=digests,
            original_native_objects=101, added_native_objects=1,
            retained_native_report_identity=baseline_row,
            retained_closed_graph_counts=dict(
                ordinary=retained["ordinary_object_count"], boot=retained["boot_object_count"]),
            additional_closed_configuration_graph_objects=1,
            retained_vm_runtime_native_objects=64,
            retained_vm_numbers=[9, 10, 11],
            complete_loaded_native_bindings=proof["images"][0]["native"]),
        anonymous_virtual_window=[0x40200000, 0x40240000],
        initial_configuration_owner="HIA",
        old_runtime_report_schema_claimed=False, old_validator_replaced=False,
        original_reports_rewritten=False, old_guest_credit_transferred=False,
        default_runtime_installed=False, full_linux_acceptance="HOLD")
    assert identity(path) == before
    assert identity(baseline_row["path"]) == baseline_row
    return view
