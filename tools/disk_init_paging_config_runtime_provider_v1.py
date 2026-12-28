#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose the verified 103-object cold paging-configuration runtime.

This distinct provider never presents a 103 image as a 102 or 101 report. The
new composition verifier validates each retained report against its own image.
The runtime observer consumes the actual 103 executable and complete physical,
anonymous-configuration, and paging-configuration proofs.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Paging configuration runtime provider requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_paging_config_runtime_v1 as composition

SCHEMA = "heptakernel.disk-init-paging-config-runtime-provider.v1"
PROVIDER = "pre-paging-cold-config-103"
EXPORT = "native_disk_init_paging_config"
RETAINED_PROVIDER = ROOT/"tools/disk_init_anon_config_runtime_provider_v1.py"
RETAINED_PROVIDER_SHA256 = "b48f10e3b1539bfb33c67bea6147b56a50554569629556be473dc68a27b6cc8c"


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def verify(path):
    """Verify the new composition without replacing either retained verifier."""
    path = Path(path).resolve()
    before = identity(path)
    legacy_verifier = composition.original.verify_runtime
    retained_verifier = composition.retained_build.verify
    retained_provider = identity(RETAINED_PROVIDER)
    assert retained_provider["sha256"] == RETAINED_PROVIDER_SHA256
    built = composition.verify(path)
    assert built["schema"] == composition.SCHEMA and built["status"] == "BUILT"
    assert built["native_linked_object_count"] == 103
    assert built["runtime_qualified"] is False and built["guest_executions"] == 0
    assert built["default_runtime_installed"] is False
    assert built["hia_compiler_invocations"] == built["new_native_calls"] == 0
    assert identity(path) == before
    assert composition.original.verify_runtime is legacy_verifier
    assert composition.retained_build.verify is retained_verifier

    baseline_row = built["baseline_report"]
    assert identity(baseline_row["path"]) == baseline_row
    baseline = json.loads(Path(baseline_row["path"]).read_bytes())
    assert baseline["schema"] == composition.retained_build.SCHEMA
    assert baseline["native_linked_object_count"] == 102 and baseline["status"] == "BUILT"
    legacy_row = baseline["baseline_report"]
    assert identity(legacy_row["path"]) == legacy_row
    legacy = json.loads(Path(legacy_row["path"]).read_bytes())
    retained = legacy["native"]
    assert legacy["native_linked_object_count"] == retained["linked_object_count"] == 101
    assert retained["preserved_vm_runtime_native"]["linked_object_count"] == 64
    assert retained["vm_frame"]["binding"]["contract"]["vm_numbers"] == [9,10,11]
    assert "native_disk_init_vm_frame" in retained["vm_frame"]["exports"]

    prior_inventory = baseline["inventory_extension"]
    assert prior_inventory["current_native_objects"] == 102
    assert prior_inventory["original_native_objects"] == 101 and prior_inventory["added_native_objects"] == 1
    assert prior_inventory["appended_export"] == composition.retained_build.EXPORT
    assert prior_inventory["appended_index"] == 101
    assert len(prior_inventory["object_paths"]) == len(prior_inventory["object_sha256"]) == 102
    assert prior_inventory["object_paths"][:101] == retained["object_paths"]
    assert prior_inventory["object_sha256"][:101] == retained["object_sha256"]
    inventory = built["inventory_extension"]
    assert inventory["current_native_objects"] == 103
    assert inventory["original_native_objects"] == 102 and inventory["added_native_objects"] == 1
    paths,digests = inventory["object_paths"],inventory["object_sha256"]
    assert len(paths) == len(set(paths)) == len(digests) == 103
    assert paths[:102] == prior_inventory["object_paths"]
    assert digests[:102] == prior_inventory["object_sha256"]
    assert paths[:101] == retained["object_paths"] and digests[:101] == retained["object_sha256"]
    assert inventory["appended_export"] == EXPORT and inventory["appended_index"] == 102
    executable = built["executable"]
    proof = executable["executable_binding"]
    assert proof["base_native_object_count"] == 102 and proof["new_native_object_count"] == 1
    assert proof["total_native_object_count"] == 103
    assert len(proof["images"]) == 2 and [row["bits"] for row in proof["images"]] == [64,32]
    assert all(len(row["native"]) == 103 for row in proof["images"])
    assert proof["images"][0]["native"] == proof["images"][1]["native"]
    assert [row["object_sha256"] for row in proof["images"][0]["native"]] == digests
    assert proof["original_native_objects_unchanged"] == 102
    assert proof["original_native_text_relative_order_preserved"] is True
    assert proof["original_ordinary_metadata_unchanged"] is True
    assert proof["retained_anon_metadata_unchanged"] is True
    assert proof["configuration_metadata_section"] == ".hia.paging_config"

    physical = built["proofs"]["physical_binding"]
    config = built["proofs"]["configuration_binding"]
    paging = built["proofs"]["paging_configuration_binding"]
    symbols = physical["symbols"]
    assert config["schema"] == composition.configuration.RETAINED_SCHEMA
    assert config["root_bytes"] == [65600,8,32]
    assert config["phase_pointer"] == "runtime_state+16"
    assert config["phase_at_image_load"] == 0 and config["phase_required_at_call"] == 8
    assert config["initial_header_bytes"] == 256 and config["initial_header_zero"] is True
    assert config["full64_refusal_guard"] is True
    assert config["actual_pt_load_bytes_checked"] is True and config["actual_linked_pointer_identity_bound"] is True
    assert config["native_configuration_object_binding_required"] is True
    assert config["native_configuration_stack_bound_required"] is True
    assert config["runtime_execution_qualified"] is False
    assert config["initial_complete_context_bytes"] == 122880

    assert paging["schema"] == composition.configuration.SCHEMA and paging["status"] == "BOUND"
    assert paging["native_export"] == EXPORT
    assert paging["physical_binding"] == physical and paging["configuration_binding"] == config
    assert paging["root_bytes"] == [64,8,40] and paging["machine_argument_words"] == 6
    assert paging["phase_pointer"] == "runtime_state+16"
    assert paging["phase_at_image_load"] == 0 and paging["phase_required_at_call"] == 2
    assert paging["initial_header_bytes"] == 64 and paging["initial_header_zero"] is True
    assert paging["initial_complete_context_bytes"] == 122880
    assert paging["initial_complete_context_sha256"] == config["initial_complete_context_sha256"]
    assert paging["initialization_write_interval"] == [0,64]
    assert paging["system_context_write_interval"] == [53248,53312]
    assert paging["expected_initialized_header_words"] == [
        3,symbols["__kernel_start"],symbols["__kernel_end"],symbols["pml4"],0,0,0,symbols["user_first"]]
    assert paging["readonly_request_words"] == [
        symbols["paging_request"],symbols["pml4"],symbols["user_first"],symbols["__kernel_end"],1]
    for name in ("full64_refusal_guard","actual_pt_load_bytes_checked","actual_linked_pointer_identity_bound",
            "native_configuration_object_binding_required","native_configuration_stack_bound_required",
            "all_four_active_stacks_excluded","complete_cold_call_chain_bound","whole_text_pt_load_bytes_checked"):
        assert paging[name] is True,name
    assert paging["runtime_execution_qualified"] is False
    assert paging["internal_configuration_calls_directly_traced"] is False
    assert paging["guest_boots"] == 0 and paging["default_runtime_installed"] is False
    assert paging["assembly_calls_bound"] == 27
    assert paging["source_derivation"]["complete_function_inverses"] is True
    assert paging["source_derivation"]["actual_elf_bytes_never_normalized"] is True
    images = [executable[key] for key in ("linked","image")]
    assert paging["final_elf_images"] == config["final_elf_images"] == images
    for name in (EXPORT,composition.retained_build.EXPORT,"native_disk_init_usercopy_frame","native_disk_init_usercopy"):
        assert name in symbols
    stack_sizes = dict(boot_stack_proof=65536,fault_stack_proof=16384,
        syscall_exit_stack_proof=262144,callback_finish_stack_proof=262144)
    for key,capacity in stack_sizes.items():
        row = built["proofs"][key]
        assert row["status"] == "PASS" and row["native_regions"] == 103
        assert row["configured_stack_bytes"] == capacity
        assert row["required_stack_bytes"] <= row["configured_stack_bytes"]

    view = dict(
        schema=SCHEMA,provider=PROVIDER,status="BUILT",
        runtime_qualified=False,native_linked_object_count=103,guest_executions=0,
        source_report=before,retained_baseline_report=baseline_row,
        retained_legacy_runtime_report=legacy_row,retained_provider_source=retained_provider,
        component_report=built["component_report"],
        component_saved_replay=built["component_saved_replay"],
        retained_anonymous_component_report=baseline["component_report"],
        retained_anonymous_component_saved_replay=baseline["component_saved_replay"],
        executable=executable,physical_binding=physical,
        configuration_binding=config,paging_configuration_binding=paging,
        stack_proofs={key:built["proofs"][key] for key in stack_sizes},
        image_frozen_monotonic_ns=executable["image_frozen_monotonic_ns"],
        artifact_manifest=built["artifact_manifest"],source_inputs=built["source_inputs"],
        native=dict(schema=SCHEMA+".inventory",linked_object_count=103,
            object_paths=paths,object_sha256=digests,
            original_native_objects=102,added_native_objects=1,
            retained_native_report_identity=legacy_row,
            retained_baseline_report_identity=baseline_row,
            retained_legacy_native_objects=101,
            retained_closed_graph_counts=dict(
                ordinary=retained["ordinary_object_count"],boot=retained["boot_object_count"]),
            additional_closed_configuration_graph_objects=2,
            retained_closed_configuration_graph_objects=1,new_closed_configuration_graph_objects=1,
            retained_vm_runtime_native_objects=64,retained_vm_numbers=[9,10,11],
            complete_loaded_native_bindings=proof["images"][0]["native"]),
        anonymous_virtual_window=[0x40200000,0x40240000],
        initial_configuration_owner="HIA",initial_paging_configuration_owner="HIA",
        initial_anonymous_configuration_owner="HIA",
        internal_configuration_calls_directly_traced=False,
        old_runtime_report_schema_claimed=False,old_validator_replaced=False,
        original_reports_rewritten=False,old_guest_credit_transferred=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    assert identity(path) == before
    assert identity(baseline_row["path"]) == baseline_row
    assert identity(legacy_row["path"]) == legacy_row
    assert identity(RETAINED_PROVIDER) == retained_provider
    assert composition.original.verify_runtime is legacy_verifier
    assert composition.retained_build.verify is retained_verifier
    return view
