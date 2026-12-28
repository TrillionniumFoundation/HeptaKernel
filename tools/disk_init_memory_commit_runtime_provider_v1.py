#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose the verified cold 104-object memory-success publication runtime.

The retained 103, 102, and 101 reports keep their own images and identities.
The current provider binds the new HIA phase-2 owner, both prior configuration
proofs, and all four unchanged stack provers. This is a cold single-BSP change.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory commit runtime provider requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_memory_commit_runtime_v1 as composition

SCHEMA = "heptakernel.disk-init-memory-commit-runtime-provider.v1"
PROVIDER = "cold-memory-commit-104"
EXPORT = "native_disk_init_memory_commit"
PAGING_EXPORT = "native_disk_init_paging_config"
RETAINED_PROVIDER = ROOT/"tools/disk_init_paging_config_runtime_provider_v1.py"
RETAINED_PROVIDER_SHA256 = "af529ddca6d3d7e82d68775f80c7f020ea76b6fa1edced714ca5c73551c9dc3f"
ANONYMOUS_PROVIDER = ROOT/"tools/disk_init_anon_config_runtime_provider_v1.py"
ANONYMOUS_PROVIDER_SHA256 = "b48f10e3b1539bfb33c67bea6147b56a50554569629556be473dc68a27b6cc8c"


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def verify(path):
    """Verify the new composition without replacing any of the three old verifiers."""
    path = Path(path).resolve()
    before = identity(path)
    derivation = source_derivation()
    legacy_verifier = composition.original.verify_runtime
    retained_verifier = composition.retained_build.verify
    anonymous_verifier = composition.retained_build.retained_build.verify
    anonymous_provider = identity(ANONYMOUS_PROVIDER)
    assert anonymous_provider["sha256"] == ANONYMOUS_PROVIDER_SHA256
    retained_provider = identity(RETAINED_PROVIDER)
    assert retained_provider["sha256"] == RETAINED_PROVIDER_SHA256
    built = composition.verify(path)
    assert built["schema"] == composition.SCHEMA and built["status"] == "BUILT"
    assert built["native_linked_object_count"] == 104
    assert built["runtime_qualified"] is False and built["guest_executions"] == 0
    assert built["default_runtime_installed"] is False
    assert built["hia_compiler_invocations"] == built["new_native_calls"] == 0
    assert identity(path) == before
    assert composition.original.verify_runtime is legacy_verifier
    assert composition.retained_build.verify is retained_verifier
    assert composition.retained_build.retained_build.verify is anonymous_verifier

    paging_row = built["baseline_report"]
    assert identity(paging_row["path"]) == paging_row
    paging_baseline = json.loads(Path(paging_row["path"]).read_bytes())
    assert paging_baseline["schema"] == composition.retained_build.SCHEMA
    assert paging_baseline["native_linked_object_count"] == 103 and paging_baseline["status"] == "BUILT"
    baseline_row = paging_baseline["baseline_report"]
    assert identity(baseline_row["path"]) == baseline_row
    baseline = json.loads(Path(baseline_row["path"]).read_bytes())
    assert baseline["schema"] == composition.retained_build.retained_build.SCHEMA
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
    assert prior_inventory["appended_export"] == composition.retained_build.retained_build.EXPORT
    assert prior_inventory["appended_index"] == 101
    assert len(prior_inventory["object_paths"]) == len(prior_inventory["object_sha256"]) == 102
    assert prior_inventory["object_paths"][:101] == retained["object_paths"]
    assert prior_inventory["object_sha256"][:101] == retained["object_sha256"]
    paging_inventory = paging_baseline["inventory_extension"]
    assert paging_inventory["current_native_objects"] == 103
    assert paging_inventory["original_native_objects"] == 102 and paging_inventory["added_native_objects"] == 1
    assert paging_inventory["appended_export"] == PAGING_EXPORT and paging_inventory["appended_index"] == 102
    assert len(paging_inventory["object_paths"]) == len(paging_inventory["object_sha256"]) == 103
    assert paging_inventory["object_paths"][:102] == prior_inventory["object_paths"]
    assert paging_inventory["object_sha256"][:102] == prior_inventory["object_sha256"]
    inventory = built["inventory_extension"]
    assert inventory["current_native_objects"] == 104
    assert inventory["original_native_objects"] == 103 and inventory["added_native_objects"] == 1
    paths,digests = inventory["object_paths"],inventory["object_sha256"]
    assert len(paths) == len(set(paths)) == len(digests) == 104
    assert paths[:103] == paging_inventory["object_paths"]
    assert digests[:103] == paging_inventory["object_sha256"]
    assert paths[:101] == retained["object_paths"] and digests[:101] == retained["object_sha256"]
    assert inventory["appended_export"] == EXPORT and inventory["appended_index"] == 103
    executable = built["executable"]
    proof = executable["executable_binding"]
    assert proof["base_native_object_count"] == 103 and proof["new_native_object_count"] == 1
    assert proof["total_native_object_count"] == 104
    assert len(proof["images"]) == 2 and [row["bits"] for row in proof["images"]] == [64,32]
    assert all(len(row["native"]) == 104 for row in proof["images"])
    assert proof["images"][0]["native"] == proof["images"][1]["native"]
    assert [row["object_sha256"] for row in proof["images"][0]["native"]] == digests
    assert proof["original_native_objects_unchanged"] == 103
    assert proof["original_native_text_relative_order_preserved"] is True
    assert proof["original_ordinary_metadata_unchanged"] is True
    assert proof["retained_anon_metadata_unchanged"] is True
    assert proof["memory_commit_metadata_section"] == ".hia.memory_commit"
    assert proof["retained_paging_metadata_unchanged"] is True
    assert proof["retained_memory_provider_objects_unchanged"] == 5
    assert proof["memory_commit_closed_graph_objects"] == 6
    assert built["memory_commit_object_recompiled"] is False
    component_native_row = built["component_native_report"]
    assert identity(component_native_row["path"]) == component_native_row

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

    assert paging["schema"] == composition.configuration.PAGING_SCHEMA and paging["status"] == "BOUND"
    assert paging["native_export"] == PAGING_EXPORT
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
    assert paging["source_derivation"]["image_byte_normalization"] is False
    memory = built["proofs"]["memory_commit_binding"]
    assert memory["schema"] == composition.configuration.SCHEMA and memory["status"] == "BOUND"
    assert memory["native_export"] == EXPORT
    assert memory["physical_binding"] == physical
    assert memory["paging_configuration_binding"] == paging
    assert memory["configuration_binding"] == config
    assert memory["retained_bindings"] == paging["retained_bindings"]
    assert memory["root_bytes"] == [1048576,None,184240] and memory["machine_argument_words"] == 6
    assert memory["startup_base_symbol"] == "boot_request" and memory["startup_end_symbol"] == "boot_stack"
    assert memory["startup_phase_offset"] == 48 and memory["phase_pointer"] == "runtime_state+16"
    assert symbols["runtime_state"]+16 == symbols["boot_request"]+48
    assert symbols["boot_stack"]-symbols["boot_request"] == 184240
    assert memory["phase_at_image_load"] == 0 and memory["published_phase_on_success"] == 2
    assert memory["assembly_phase2_store_bytes"] == 0
    assert memory["initial_complete_startup_bytes"] == 184240
    assert len(memory["initial_startup_load_proofs"]) == 2
    assert all(row["initial_startup_sha256"] == memory["initial_complete_startup_sha256"]
        and row["file_backed_bytes"]+row["loader_zero_fill_bytes"] == 184240
        and row["load_flags"] == 6 for row in memory["initial_startup_load_proofs"])
    assert memory["initial_complete_context_bytes"] == 122880
    assert memory["initial_complete_context_sha256"] == paging["initial_complete_context_sha256"]
    assert memory["initial_paging_header_zero_bytes"] == 64
    assert memory["initial_anonymous_header_zero_bytes"] == 256
    assert memory["native_closed_graph_objects"] == 6
    assert memory["native_closed_graph_abi_records"] == 11 and memory["native_closed_graph_calls"] == 5
    assert memory["original_provider_objects_unchanged"] is True
    assert memory["assembly_calls_bound"] == 27
    assert memory["changed_original_call_targets"] == ["memory"]
    assert memory["all_other_24_call_targets_retained"] is True
    assert memory["original_configuration_call_sites_retained"] == 2
    assert paging["phase2_publication_bound_by_memory_commit"] is True
    assert "phase2_publication_bound_by_memory_start" not in paging
    assert paging["retained_bindings"]["memory_start"]["phase_bytes_hex"] == ""
    assert paging["retained_bindings"]["memory_start"]["assembly_phase2_store_bytes"] == 0
    assert paging["retained_bindings"]["memory_start"]["memory_commit_binding"] == memory["memory_commit_binding"]
    for name in ("complete_u64_zero_success_required","no_additional_writes_on_nonzero",
            "phase2_publication_owned_by_hia","publication_before_wrapper_return",
            "complete_initial_startup_request_and_observations_bound",
            "full_startup_bytes_at_call_not_claimed","initial_context_function_unchanged",
            "full64_refusal_guard","actual_pt_load_bytes_checked","actual_linked_pointer_identity_bound",
            "all_four_active_stacks_excluded","whole_text_pt_load_bytes_checked",
            "complete_cold_call_chain_bound","native_memory_commit_object_binding_required",
            "native_memory_commit_stack_bound_required","all_four_original_stack_proofs_required"):
        assert memory[name] is True,name
    for name in ("instruction_timing_equivalent","atomic_phase_publication_claimed",
            "runtime_execution_qualified","internal_memory_commit_calls_directly_traced",
            "default_runtime_installed"):
        assert memory[name] is False,name
    assert memory["guest_boots"] == 0 and memory["full_linux_acceptance"] == "HOLD"
    images = [executable[key] for key in ("linked","image")]
    assert memory["final_elf_images"] == paging["final_elf_images"] == config["final_elf_images"] == images
    for name in (EXPORT,PAGING_EXPORT,composition.retained_build.retained_build.EXPORT,"native_disk_init_usercopy_frame","native_disk_init_usercopy"):
        assert name in symbols
    stack_sizes = dict(boot_stack_proof=65536,fault_stack_proof=16384,
        syscall_exit_stack_proof=262144,callback_finish_stack_proof=262144)
    for key,capacity in stack_sizes.items():
        row = built["proofs"][key]
        assert row["status"] == "PASS" and row["native_regions"] == 104
        assert row["configured_stack_bytes"] == capacity
        assert row["required_stack_bytes"] <= row["configured_stack_bytes"]

    view = dict(
        schema=SCHEMA,provider=PROVIDER,status="BUILT",
        runtime_qualified=False,native_linked_object_count=104,guest_executions=0,
        source_report=before,retained_baseline_report=paging_row,
        retained_paging_runtime_report=paging_row,retained_anonymous_runtime_report=baseline_row,
        retained_legacy_runtime_report=legacy_row,retained_provider_source=retained_provider,
        retained_anonymous_provider_source=anonymous_provider,source_derivation=derivation,
        component_report=built["component_report"],component_native_report=component_native_row,
        component_saved_replay=built["component_saved_replay"],
        retained_anonymous_component_report=baseline["component_report"],
        retained_anonymous_component_saved_replay=baseline["component_saved_replay"],
        retained_paging_component_report=paging_baseline["component_report"],
        retained_paging_component_saved_replay=paging_baseline["component_saved_replay"],
        executable=executable,physical_binding=physical,
        configuration_binding=config,paging_configuration_binding=paging,memory_commit_binding=memory,
        stack_proofs={key:built["proofs"][key] for key in stack_sizes},
        image_frozen_monotonic_ns=executable["image_frozen_monotonic_ns"],
        artifact_manifest=built["artifact_manifest"],source_inputs=built["source_inputs"],
        native=dict(schema=SCHEMA+".inventory",linked_object_count=104,
            object_paths=paths,object_sha256=digests,
            original_native_objects=103,added_native_objects=1,
            retained_native_report_identity=legacy_row,
            retained_baseline_report_identity=paging_row,
            retained_anonymous_report_identity=baseline_row,
            retained_legacy_native_objects=101,
            retained_closed_graph_counts=dict(
                ordinary=retained["ordinary_object_count"],boot=retained["boot_object_count"]),
            additional_closed_configuration_graph_objects=2,
            retained_closed_configuration_graph_objects=2,new_closed_configuration_graph_objects=0,
            additional_closed_memory_commit_graph_objects=1,new_closed_memory_commit_graph_objects=1,
            memory_commit_closed_graph_objects=6,retained_memory_provider_objects=5,
            retained_vm_runtime_native_objects=64,retained_vm_numbers=[9,10,11],
            complete_loaded_native_bindings=proof["images"][0]["native"]),
        anonymous_virtual_window=[0x40200000,0x40240000],
        initial_configuration_owner="HIA",initial_paging_configuration_owner="HIA",
        initial_anonymous_configuration_owner="HIA",
        initial_memory_success_phase_owner="HIA",memory_success_phase=2,
        internal_memory_commit_calls_directly_traced=False,
        internal_configuration_calls_directly_traced=False,
        old_runtime_report_schema_claimed=False,old_validator_replaced=False,
        original_reports_rewritten=False,old_guest_credit_transferred=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    assert identity(path) == before
    assert identity(baseline_row["path"]) == baseline_row
    assert identity(legacy_row["path"]) == legacy_row
    assert identity(RETAINED_PROVIDER) == retained_provider
    assert identity(ANONYMOUS_PROVIDER) == anonymous_provider
    assert identity(paging_row["path"]) == paging_row
    assert identity(component_native_row["path"]) == component_native_row
    assert source_derivation() == derivation
    assert composition.original.verify_runtime is legacy_verifier
    assert composition.retained_build.verify is retained_verifier
    assert composition.retained_build.retained_build.verify is anonymous_verifier
    return view

# BEGIN MEMORY-COMMIT PROVIDER DERIVATION PROOF
PROVIDER_EDITS = [
  [
    "\"\"\"Expose the verified 103-object cold paging-configuration runtime.\n\nThis distinct provider never presents a 103 image as a 102 or 101 report. The\nnew composition verifier validates each retained report against its own image.\nThe runtime observer consumes the actual 103 executable and complete physical,\nanonymous-configuration, and paging-configuration proofs.\n\"\"\"",
    "\"\"\"Expose the verified cold 104-object memory-success publication runtime.\n\nThe retained 103, 102, and 101 reports keep their own images and identities.\nThe current provider binds the new HIA phase-2 owner, both prior configuration\nproofs, and all four unchanged stack provers. This is a cold single-BSP change.\n\"\"\"",
    1
  ],
  [
    "Paging configuration runtime provider requires assertions",
    "Memory commit runtime provider requires assertions",
    1
  ],
  [
    "import build_disk_init_paging_config_runtime_v1 as composition",
    "import build_disk_init_memory_commit_runtime_v1 as composition",
    1
  ],
  [
    "SCHEMA = \"heptakernel.disk-init-paging-config-runtime-provider.v1\"",
    "SCHEMA = \"heptakernel.disk-init-memory-commit-runtime-provider.v1\"",
    1
  ],
  [
    "PROVIDER = \"pre-paging-cold-config-103\"",
    "PROVIDER = \"cold-memory-commit-104\"",
    1
  ],
  [
    "EXPORT = \"native_disk_init_paging_config\"",
    "EXPORT = \"native_disk_init_memory_commit\"\nPAGING_EXPORT = \"native_disk_init_paging_config\"",
    1
  ],
  [
    "RETAINED_PROVIDER = ROOT/\"tools/disk_init_anon_config_runtime_provider_v1.py\"\nRETAINED_PROVIDER_SHA256 = \"b48f10e3b1539bfb33c67bea6147b56a50554569629556be473dc68a27b6cc8c\"",
    "RETAINED_PROVIDER = ROOT/\"tools/disk_init_paging_config_runtime_provider_v1.py\"\nRETAINED_PROVIDER_SHA256 = \"af529ddca6d3d7e82d68775f80c7f020ea76b6fa1edced714ca5c73551c9dc3f\"\nANONYMOUS_PROVIDER = ROOT/\"tools/disk_init_anon_config_runtime_provider_v1.py\"\nANONYMOUS_PROVIDER_SHA256 = \"b48f10e3b1539bfb33c67bea6147b56a50554569629556be473dc68a27b6cc8c\"",
    1
  ],
  [
    "\"\"\"Verify the new composition without replacing either retained verifier.\"\"\"",
    "\"\"\"Verify the new composition without replacing any of the three old verifiers.\"\"\"",
    1
  ],
  [
    "    before = identity(path)\n",
    "    before = identity(path)\n    derivation = source_derivation()\n",
    1
  ],
  [
    "    retained_verifier = composition.retained_build.verify\n",
    "    retained_verifier = composition.retained_build.verify\n    anonymous_verifier = composition.retained_build.retained_build.verify\n    anonymous_provider = identity(ANONYMOUS_PROVIDER)\n    assert anonymous_provider[\"sha256\"] == ANONYMOUS_PROVIDER_SHA256\n",
    1
  ],
  [
    "    assert built[\"native_linked_object_count\"] == 103",
    "    assert built[\"native_linked_object_count\"] == 104",
    1
  ],
  [
    "    assert composition.retained_build.verify is retained_verifier",
    "    assert composition.retained_build.verify is retained_verifier\n    assert composition.retained_build.retained_build.verify is anonymous_verifier",
    2
  ],
  [
    "    baseline_row = built[\"baseline_report\"]",
    "    paging_row = built[\"baseline_report\"]\n    assert identity(paging_row[\"path\"]) == paging_row\n    paging_baseline = json.loads(Path(paging_row[\"path\"]).read_bytes())\n    assert paging_baseline[\"schema\"] == composition.retained_build.SCHEMA\n    assert paging_baseline[\"native_linked_object_count\"] == 103 and paging_baseline[\"status\"] == \"BUILT\"\n    baseline_row = paging_baseline[\"baseline_report\"]",
    1
  ],
  [
    "    assert baseline[\"schema\"] == composition.retained_build.SCHEMA",
    "    assert baseline[\"schema\"] == composition.retained_build.retained_build.SCHEMA",
    1
  ],
  [
    "    assert prior_inventory[\"appended_export\"] == composition.retained_build.EXPORT",
    "    assert prior_inventory[\"appended_export\"] == composition.retained_build.retained_build.EXPORT",
    1
  ],
  [
    "    inventory = built[\"inventory_extension\"]",
    "    paging_inventory = paging_baseline[\"inventory_extension\"]\n    assert paging_inventory[\"current_native_objects\"] == 103\n    assert paging_inventory[\"original_native_objects\"] == 102 and paging_inventory[\"added_native_objects\"] == 1\n    assert paging_inventory[\"appended_export\"] == PAGING_EXPORT and paging_inventory[\"appended_index\"] == 102\n    assert len(paging_inventory[\"object_paths\"]) == len(paging_inventory[\"object_sha256\"]) == 103\n    assert paging_inventory[\"object_paths\"][:102] == prior_inventory[\"object_paths\"]\n    assert paging_inventory[\"object_sha256\"][:102] == prior_inventory[\"object_sha256\"]\n    inventory = built[\"inventory_extension\"]",
    1
  ],
  [
    "    assert inventory[\"current_native_objects\"] == 103",
    "    assert inventory[\"current_native_objects\"] == 104",
    1
  ],
  [
    "    assert inventory[\"original_native_objects\"] == 102 and inventory[\"added_native_objects\"] == 1",
    "    assert inventory[\"original_native_objects\"] == 103 and inventory[\"added_native_objects\"] == 1",
    1
  ],
  [
    "    assert len(paths) == len(set(paths)) == len(digests) == 103",
    "    assert len(paths) == len(set(paths)) == len(digests) == 104",
    1
  ],
  [
    "    assert paths[:102] == prior_inventory[\"object_paths\"]",
    "    assert paths[:103] == paging_inventory[\"object_paths\"]",
    1
  ],
  [
    "    assert digests[:102] == prior_inventory[\"object_sha256\"]",
    "    assert digests[:103] == paging_inventory[\"object_sha256\"]",
    1
  ],
  [
    "    assert inventory[\"appended_export\"] == EXPORT and inventory[\"appended_index\"] == 102",
    "    assert inventory[\"appended_export\"] == EXPORT and inventory[\"appended_index\"] == 103",
    1
  ],
  [
    "    assert proof[\"base_native_object_count\"] == 102 and proof[\"new_native_object_count\"] == 1",
    "    assert proof[\"base_native_object_count\"] == 103 and proof[\"new_native_object_count\"] == 1",
    1
  ],
  [
    "    assert proof[\"total_native_object_count\"] == 103",
    "    assert proof[\"total_native_object_count\"] == 104",
    1
  ],
  [
    "    assert all(len(row[\"native\"]) == 103 for row in proof[\"images\"])",
    "    assert all(len(row[\"native\"]) == 104 for row in proof[\"images\"])",
    1
  ],
  [
    "    assert proof[\"original_native_objects_unchanged\"] == 102",
    "    assert proof[\"original_native_objects_unchanged\"] == 103",
    1
  ],
  [
    "    assert proof[\"configuration_metadata_section\"] == \".hia.paging_config\"",
    "    assert proof[\"memory_commit_metadata_section\"] == \".hia.memory_commit\"\n    assert proof[\"retained_paging_metadata_unchanged\"] is True\n    assert proof[\"retained_memory_provider_objects_unchanged\"] == 5\n    assert proof[\"memory_commit_closed_graph_objects\"] == 6\n    assert built[\"memory_commit_object_recompiled\"] is False\n    component_native_row = built[\"component_native_report\"]\n    assert identity(component_native_row[\"path\"]) == component_native_row",
    1
  ],
  [
    "    assert paging[\"schema\"] == composition.configuration.SCHEMA and paging[\"status\"] == \"BOUND\"",
    "    assert paging[\"schema\"] == composition.configuration.PAGING_SCHEMA and paging[\"status\"] == \"BOUND\"",
    1
  ],
  [
    "    assert paging[\"native_export\"] == EXPORT",
    "    assert paging[\"native_export\"] == PAGING_EXPORT",
    1
  ],
  [
    "    assert paging[\"source_derivation\"][\"actual_elf_bytes_never_normalized\"] is True",
    "    assert paging[\"source_derivation\"][\"image_byte_normalization\"] is False",
    1
  ],
  [
    "    images = [executable[key] for key in (\"linked\",\"image\")]",
    "    memory = built[\"proofs\"][\"memory_commit_binding\"]\n    assert memory[\"schema\"] == composition.configuration.SCHEMA and memory[\"status\"] == \"BOUND\"\n    assert memory[\"native_export\"] == EXPORT\n    assert memory[\"physical_binding\"] == physical\n    assert memory[\"paging_configuration_binding\"] == paging\n    assert memory[\"configuration_binding\"] == config\n    assert memory[\"retained_bindings\"] == paging[\"retained_bindings\"]\n    assert memory[\"root_bytes\"] == [1048576,None,184240] and memory[\"machine_argument_words\"] == 6\n    assert memory[\"startup_base_symbol\"] == \"boot_request\" and memory[\"startup_end_symbol\"] == \"boot_stack\"\n    assert memory[\"startup_phase_offset\"] == 48 and memory[\"phase_pointer\"] == \"runtime_state+16\"\n    assert symbols[\"runtime_state\"]+16 == symbols[\"boot_request\"]+48\n    assert symbols[\"boot_stack\"]-symbols[\"boot_request\"] == 184240\n    assert memory[\"phase_at_image_load\"] == 0 and memory[\"published_phase_on_success\"] == 2\n    assert memory[\"assembly_phase2_store_bytes\"] == 0\n    assert memory[\"initial_complete_startup_bytes\"] == 184240\n    assert len(memory[\"initial_startup_load_proofs\"]) == 2\n    assert all(row[\"initial_startup_sha256\"] == memory[\"initial_complete_startup_sha256\"]\n        and row[\"file_backed_bytes\"]+row[\"loader_zero_fill_bytes\"] == 184240\n        and row[\"load_flags\"] == 6 for row in memory[\"initial_startup_load_proofs\"])\n    assert memory[\"initial_complete_context_bytes\"] == 122880\n    assert memory[\"initial_complete_context_sha256\"] == paging[\"initial_complete_context_sha256\"]\n    assert memory[\"initial_paging_header_zero_bytes\"] == 64\n    assert memory[\"initial_anonymous_header_zero_bytes\"] == 256\n    assert memory[\"native_closed_graph_objects\"] == 6\n    assert memory[\"native_closed_graph_abi_records\"] == 11 and memory[\"native_closed_graph_calls\"] == 5\n    assert memory[\"original_provider_objects_unchanged\"] is True\n    assert memory[\"assembly_calls_bound\"] == 27\n    assert memory[\"changed_original_call_targets\"] == [\"memory\"]\n    assert memory[\"all_other_24_call_targets_retained\"] is True\n    assert memory[\"original_configuration_call_sites_retained\"] == 2\n    assert paging[\"phase2_publication_bound_by_memory_commit\"] is True\n    assert \"phase2_publication_bound_by_memory_start\" not in paging\n    assert paging[\"retained_bindings\"][\"memory_start\"][\"phase_bytes_hex\"] == \"\"\n    assert paging[\"retained_bindings\"][\"memory_start\"][\"assembly_phase2_store_bytes\"] == 0\n    assert paging[\"retained_bindings\"][\"memory_start\"][\"memory_commit_binding\"] == memory[\"memory_commit_binding\"]\n    for name in (\"complete_u64_zero_success_required\",\"no_additional_writes_on_nonzero\",\n            \"phase2_publication_owned_by_hia\",\"publication_before_wrapper_return\",\n            \"complete_initial_startup_request_and_observations_bound\",\n            \"full_startup_bytes_at_call_not_claimed\",\"initial_context_function_unchanged\",\n            \"full64_refusal_guard\",\"actual_pt_load_bytes_checked\",\"actual_linked_pointer_identity_bound\",\n            \"all_four_active_stacks_excluded\",\"whole_text_pt_load_bytes_checked\",\n            \"complete_cold_call_chain_bound\",\"native_memory_commit_object_binding_required\",\n            \"native_memory_commit_stack_bound_required\",\"all_four_original_stack_proofs_required\"):\n        assert memory[name] is True,name\n    for name in (\"instruction_timing_equivalent\",\"atomic_phase_publication_claimed\",\n            \"runtime_execution_qualified\",\"internal_memory_commit_calls_directly_traced\",\n            \"default_runtime_installed\"):\n        assert memory[name] is False,name\n    assert memory[\"guest_boots\"] == 0 and memory[\"full_linux_acceptance\"] == \"HOLD\"\n    images = [executable[key] for key in (\"linked\",\"image\")]",
    1
  ],
  [
    "    assert paging[\"final_elf_images\"] == config[\"final_elf_images\"] == images",
    "    assert memory[\"final_elf_images\"] == paging[\"final_elf_images\"] == config[\"final_elf_images\"] == images",
    1
  ],
  [
    "    for name in (EXPORT,composition.retained_build.EXPORT,\"native_disk_init_usercopy_frame\",\"native_disk_init_usercopy\"):",
    "    for name in (EXPORT,PAGING_EXPORT,composition.retained_build.retained_build.EXPORT,\"native_disk_init_usercopy_frame\",\"native_disk_init_usercopy\"):",
    1
  ],
  [
    "        assert row[\"status\"] == \"PASS\" and row[\"native_regions\"] == 103",
    "        assert row[\"status\"] == \"PASS\" and row[\"native_regions\"] == 104",
    1
  ],
  [
    "        runtime_qualified=False,native_linked_object_count=103,guest_executions=0,",
    "        runtime_qualified=False,native_linked_object_count=104,guest_executions=0,",
    1
  ],
  [
    "        source_report=before,retained_baseline_report=baseline_row,",
    "        source_report=before,retained_baseline_report=paging_row,\n        retained_paging_runtime_report=paging_row,retained_anonymous_runtime_report=baseline_row,",
    1
  ],
  [
    "        retained_legacy_runtime_report=legacy_row,retained_provider_source=retained_provider,",
    "        retained_legacy_runtime_report=legacy_row,retained_provider_source=retained_provider,\n        retained_anonymous_provider_source=anonymous_provider,source_derivation=derivation,",
    1
  ],
  [
    "        component_report=built[\"component_report\"],",
    "        component_report=built[\"component_report\"],component_native_report=component_native_row,",
    1
  ],
  [
    "        retained_anonymous_component_saved_replay=baseline[\"component_saved_replay\"],",
    "        retained_anonymous_component_saved_replay=baseline[\"component_saved_replay\"],\n        retained_paging_component_report=paging_baseline[\"component_report\"],\n        retained_paging_component_saved_replay=paging_baseline[\"component_saved_replay\"],",
    1
  ],
  [
    "        configuration_binding=config,paging_configuration_binding=paging,",
    "        configuration_binding=config,paging_configuration_binding=paging,memory_commit_binding=memory,",
    1
  ],
  [
    "        native=dict(schema=SCHEMA+\".inventory\",linked_object_count=103,",
    "        native=dict(schema=SCHEMA+\".inventory\",linked_object_count=104,",
    1
  ],
  [
    "            original_native_objects=102,added_native_objects=1,",
    "            original_native_objects=103,added_native_objects=1,",
    1
  ],
  [
    "            retained_baseline_report_identity=baseline_row,",
    "            retained_baseline_report_identity=paging_row,\n            retained_anonymous_report_identity=baseline_row,",
    1
  ],
  [
    "            retained_closed_configuration_graph_objects=1,new_closed_configuration_graph_objects=1,",
    "            retained_closed_configuration_graph_objects=2,new_closed_configuration_graph_objects=0,\n            additional_closed_memory_commit_graph_objects=1,new_closed_memory_commit_graph_objects=1,\n            memory_commit_closed_graph_objects=6,retained_memory_provider_objects=5,",
    1
  ],
  [
    "        initial_anonymous_configuration_owner=\"HIA\",",
    "        initial_anonymous_configuration_owner=\"HIA\",\n        initial_memory_success_phase_owner=\"HIA\",memory_success_phase=2,\n        internal_memory_commit_calls_directly_traced=False,",
    1
  ],
  [
    "    assert identity(RETAINED_PROVIDER) == retained_provider",
    "    assert identity(RETAINED_PROVIDER) == retained_provider\n    assert identity(ANONYMOUS_PROVIDER) == anonymous_provider\n    assert identity(paging_row[\"path\"]) == paging_row\n    assert identity(component_native_row[\"path\"]) == component_native_row\n    assert source_derivation() == derivation",
    1
  ]
]

def source_derivation():
    """Inverse the complete retained provider file and name the appended proof."""
    current=Path(__file__).read_bytes()
    original=RETAINED_PROVIDER.read_bytes()
    assert hashlib.sha256(original).hexdigest()==RETAINED_PROVIDER_SHA256
    marker=chr(10)+"# BEGIN MEMORY-COMMIT PROVIDER DERIVATION PROOF"+chr(10)
    source=current.decode()
    assert source.count(marker)==1
    body,proof_source=source.split(marker)
    forward=original.decode()
    rows=[]
    for before,after,count in PROVIDER_EDITS:
        assert before and after and before!=after and type(count) is int and count>0
        assert forward.count(before)==count
        forward=forward.replace(before,after)
        rows.append(dict(original_sha256=hashlib.sha256(before.encode()).hexdigest(),
            derived_sha256=hashlib.sha256(after.encode()).hexdigest(),
            original_bytes=len(before.encode()),derived_bytes=len(after.encode()),
            occurrences=count))
    assert forward==body,"complete derived provider body differs"
    inverse=body
    for before,after,count in reversed(PROVIDER_EDITS):
        assert inverse.count(after)==count
        inverse=inverse.replace(after,before)
    assert inverse.encode()==original,"complete original provider inverse differs"
    assert Path(__file__).read_bytes()==current
    return dict(schema=SCHEMA+".source-derivation",status="SOURCE_DERIVATION_PASS",
        original_provider=identity(RETAINED_PROVIDER),derived_provider=identity(__file__),
        complete_original_file_derived=True,complete_original_body_inverse=True,
        original_provider_file_unchanged=True,explicit_replacements=len(PROVIDER_EDITS),
        changes=rows,derived_provider_body_bytes=len(body.encode()),
        appended_source_derivation_proof_bytes=len(proof_source.encode()),
        appended_source_derivation_proof_sha256=hashlib.sha256(proof_source.encode()).hexdigest(),
        three_retained_verifier_function_identity_checks_preserved=True,
        original_reports_rewritten=False,old_guest_credit_transferred=False,
        native_subject_calls=0,guest_boots=0,full_linux_acceptance="HOLD")
