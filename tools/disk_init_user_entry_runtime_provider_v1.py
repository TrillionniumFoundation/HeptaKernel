#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose the separately verified 105-object initial-user-entry runtime."""
from __future__ import annotations
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("User-entry runtime provider requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_user_entry_runtime_v1 as composition

SCHEMA = "heptakernel.disk-init-user-entry-runtime-provider.v1"
PROVIDER = "initial-user-entry-105"
identity = composition.identity


def verify(path):
    """Use each retained report for its own image and construct a new 105 view."""
    path = Path(path).resolve()
    before = identity(path)
    built = composition.verify(path)
    assert built["schema"] == composition.SCHEMA and built["status"] == "BUILT"
    assert built["native_linked_object_count"] == 105
    assert built["runtime_qualified"] is False and built["guest_executions"] == 0
    assert built["default_runtime_installed"] is False
    baseline = composition.read(composition.checked(built["baseline_report"]))
    prior = baseline["inventory_extension"]
    extension = built["inventory_extension"]
    assert extension["current_native_objects"] == 105
    assert extension["original_native_objects"] == 104 and extension["added_native_objects"] == 1
    assert extension["appended_export"] == composition.EXPORT
    assert extension["object_paths"][:104] == prior["object_paths"]
    assert extension["object_sha256"][:104] == prior["object_sha256"]
    executable = built["executable"]
    binding = executable["executable_binding"]
    assert binding["original_native_objects_unchanged"] == 104
    assert binding["base_native_object_count"] == 104 and binding["new_native_object_count"] == 1
    assert binding["total_native_object_count"] == 105
    assert binding["complete_user_entry_text_and_metadata_bound"] is True
    assert [row["bits"] for row in binding["images"]] == [64, 32]
    assert binding["images"][0]["native"] == binding["images"][1]["native"]
    assert [row["object_sha256"] for row in binding["images"][0]["native"]] == extension["object_sha256"]

    proofs = built["proofs"]
    physical = proofs["physical_binding"]
    symbols = physical["symbols"]
    memory = proofs["retained_memory_and_configuration_binding"]
    paging, anonymous = memory["paging_configuration_binding"], memory["configuration_binding"]
    entry = proofs["user_entry_binding"]
    assert memory["physical_binding"] == paging["physical_binding"] == physical
    assert paging["configuration_binding"] == anonymous
    assert memory["assembly_calls_bound"] == 27
    assert proofs["retained_transport_calls_bound"] == 27 and proofs["new_transport_calls_bound"] == 2
    assert proofs["assembly_calls_bound"] == entry["total_transport_calls"] == 29
    assert entry["schema"] == composition.entry_binding.SCHEMA and entry["status"] == "BOUND"
    assert entry["native_export"] == composition.EXPORT and entry["runtime_bytes"] == 512
    assert entry["runtime_base"] == symbols["runtime_state"] == symbols["exec_fetch_context"]
    assert entry["stage_values"] == [0, 1] and entry["removed_assembly_phase_stores"] == [11, 14]
    assert entry["removed_assembly_counter_increment"] == 104
    assert entry["entry_full64_success_required"] is True
    assert entry["timer_call_retained"] is True and entry["timer_full64_success_required"] is True
    assert entry["actual_pt_load_bytes_checked"] is True and entry["all_four_live_stacks_excluded"] is True
    assert entry["unexpected_return_fatal_result_owned_by_hia"] is True
    assert entry["runtime_qualified"] is False and entry["guest_executions"] == 0
    images = [executable[key] for key in ("linked", "image")]
    assert memory["final_elf_images"] == paging["final_elf_images"] == anonymous["final_elf_images"] == images
    capacities = dict(boot_stack_proof=65536, fault_stack_proof=16384,
                      syscall_exit_stack_proof=262144, callback_finish_stack_proof=262144)
    for name, capacity in capacities.items():
        proof = proofs[name]
        assert proof["status"] == "PASS" and proof["native_regions"] == 105
        assert proof["configured_stack_bytes"] == capacity and proof["required_stack_bytes"] <= capacity

    view = dict(schema=SCHEMA, provider=PROVIDER, status="BUILT", runtime_qualified=False,
        native_linked_object_count=105, guest_executions=0, source_report=before,
        retained_baseline_report=built["baseline_report"], component_report=built["component_report"],
        component_native_report=built["component_native_report"],
        executable=executable, physical_binding=physical,
        configuration_binding=anonymous, paging_configuration_binding=paging,
        memory_commit_binding=memory, user_entry_binding=entry,
        stack_proofs={name: proofs[name] for name in capacities},
        image_frozen_monotonic_ns=executable["image_frozen_monotonic_ns"],
        artifact_manifest=built["artifact_manifest"], source_inputs=built["source_inputs"],
        native=dict(schema=SCHEMA + ".inventory", linked_object_count=105,
            object_paths=extension["object_paths"], object_sha256=extension["object_sha256"],
            original_native_objects=104, added_native_objects=1,
            complete_loaded_native_bindings=binding["images"][0]["native"]),
        anonymous_virtual_window=[0x40200000, 0x40240000],
        initial_configuration_owner="HIA", initial_paging_configuration_owner="HIA",
        initial_anonymous_configuration_owner="HIA", initial_memory_success_phase_owner="HIA",
        initial_user_entry_state_owner="HIA", initial_user_entry_counter_offset=104,
        initial_user_entry_stage_values=[0, 1], unexpected_return_guest_path_qualified=False,
        internal_user_entry_calls_directly_traced=False, internal_memory_commit_calls_directly_traced=False,
        internal_configuration_calls_directly_traced=False,
        old_runtime_report_schema_claimed=False, old_validator_replaced=False,
        original_reports_rewritten=False, old_guest_credit_transferred=False,
        default_runtime_installed=False, full_linux_acceptance="HOLD")
    assert identity(path) == before
    assert identity(built["baseline_report"]["path"]) == built["baseline_report"]
    return view


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.build_report), sort_keys=True))
