#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose the fully rebound runtime107 and its separate unconnected runtime105."""
from __future__ import annotations
import hashlib
import json
import os
import re
import time
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime107 provider requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_uname_runtime107_v1 as composition
import disk_init_user_entry_runtime_provider_v1 as predecessor

SCHEMA = "heptakernel.disk-init-uname-runtime107-provider.v1"
PROVIDER = "owned-uname-runtime107"
identity = composition.identity


def verify(path):
    """Read the actual 107 image; never relabel an earlier runtime or report."""
    path = Path(path).resolve()
    before = identity(path)
    built = composition.verify(path)
    assert built["schema"] == composition.SCHEMA and built["status"] == "BUILT"
    assert built["native_linked_object_count"] == 107
    assert built["hia_compiler_invocations"] == built["new_native_calls"] == built["guest_executions"] == 0
    assert all(built[name] is False for name in composition.FALSE_CLAIMS)
    assert built["full_linux_acceptance"] == "HOLD"
    original = composition.read(built["inputs"]["baseline"]["path"])
    extension = built["inventory_extension"]
    assert extension["original_native_objects"] == 105 and extension["added_native_objects"] == 2
    assert extension["current_native_objects"] == 107
    assert extension["appended_exports"] == [composition.EXPORT, composition.OWNER]
    for name in ("object_paths", "object_sha256"):
        assert extension[name][:105] == original["inventory_extension"][name]
        assert len(extension[name]) == 107
    executable = built["executable"]
    binding = executable["executable_binding"]
    assert binding["total_native_object_count"] == 107
    assert binding["original_native_objects_unchanged"] == 105 and binding["appended_native_objects"] == 2
    assert binding["complete_added_uname_text_and_metadata_bound"] is True
    assert binding["full_native_placement_reverified"] is True
    assert binding["inventory_order_preserved"] is True
    assert binding["original_physical_order_preserved"] is False
    assert [row["bits"] for row in binding["images"]] == [64, 32]
    assert binding["images"][0]["native"] == binding["images"][1]["native"]
    rows = binding["images"][0]["native"]
    assert [row["object_sha256"] for row in rows] == extension["object_sha256"]
    assert [row["path"] for row in rows] == extension["object_paths"]
    assert rows[105]["exports"].keys() == {composition.EXPORT}
    assert rows[106]["exports"].keys() == {composition.OWNER}
    assert len(rows[105]["relocations"]) == 38 and rows[106]["relocations"] == []
    assert binding["bootcall_aggregate"]["object_inventory_count"] == 107
    assert binding["retained_bootcall_aggregate"]["both_images_fully_rebound"] is True
    assert built["owner_native_evidence"]["status"] == "BOUND"
    assert built["owner_native_evidence"]["complete_tested_library_text_bound"] is True

    proofs = built["proofs"]
    physical = proofs["physical_binding"]
    symbols = physical["symbols"]
    memory = proofs["cold_memory_binding"]
    paging = memory["paging_configuration_binding"]
    anonymous = memory["configuration_binding"]
    entry = proofs["user_entry_binding"]
    assert memory["physical_binding"] == paging["physical_binding"] == physical
    assert paging["configuration_binding"] == anonymous
    assert memory["schema"] == composition.cold_binding.SCHEMA
    assert memory["assembly_calls_bound"] == 27
    assert memory["changed_original_call_targets"] == ["memory", "bridge"]
    assert memory["retained_native_call_binding"]["bridge"]["target_symbol"] == composition.EXPORT
    assert memory["retained_native_call_binding"]["bridge"]["target"] == symbols[composition.EXPORT]
    assert entry["schema"] == composition.previous.entry_binding.SCHEMA and entry["status"] == "BOUND"
    assert entry["native_export"] == composition.previous.EXPORT and entry["total_transport_calls"] == 29
    assert entry["runtime_base"] == symbols["runtime_state"] == symbols["exec_fetch_context"]
    assert entry["runtime_bytes"] == 512 and entry["stage_values"] == [0, 1]
    assert entry["removed_assembly_phase_stores"] == [11, 14]
    assert entry["removed_assembly_counter_increment"] == 104
    for name in ("entry_full64_success_required", "timer_call_retained", "timer_full64_success_required",
                 "actual_pt_load_bytes_checked", "all_four_live_stacks_excluded",
                 "unexpected_return_fatal_result_owned_by_hia"):
        assert entry[name] is True, name
    assert entry["runtime_qualified"] is False and entry["guest_executions"] == 0
    images = [executable[name] for name in ("linked", "image")]
    assert memory["final_elf_images"] == paging["final_elf_images"] == anonymous["final_elf_images"] == images
    capacities = dict(boot_stack_proof=65536, fault_stack_proof=16384,
                      syscall_stack_proof=262144, callback_stack_proof=262144)
    for name, capacity in capacities.items():
        proof = proofs[name]
        assert proof["status"] == "PASS" and proof["native_regions"] == 107
        assert proof["configured_stack_bytes"] == capacity and proof["required_stack_bytes"] <= capacity
    assert proofs["syscall_stack_proof"]["callback"]["bridge_export"] == composition.EXPORT
    assert proofs["callback_stack_proof"]["ordinary_callback_ret_bound"] is True
    assert proofs["complete_observer_bytes"]["observer_source"]["native_objects"] == 107
    frozen = executable["image_frozen_monotonic_ns"]
    assert type(frozen) is int and frozen > 0
    view = dict(schema=SCHEMA, provider=PROVIDER, status="BUILT", runtime_qualified=False,
        native_linked_object_count=107, guest_executions=0, source_report=before,
        retained_baseline_report=built["inputs"]["baseline"], executable=executable,
        physical_binding=physical, configuration_binding=anonymous,
        paging_configuration_binding=paging, memory_commit_binding=memory, user_entry_binding=entry,
        stack_proofs={name: proofs[name] for name in capacities},
        image_frozen_monotonic_ns=frozen, artifact_manifest=built["artifact_manifest"],
        source_inputs=built["source_inputs"], owner_native_evidence=built["owner_native_evidence"],
        native=dict(schema=SCHEMA + ".inventory", linked_object_count=107,
            object_paths=extension["object_paths"], object_sha256=extension["object_sha256"],
            original_native_objects=105, added_native_objects=2, complete_loaded_native_bindings=rows),
        callback_export=composition.EXPORT, uts_owner_export=composition.OWNER,
        anonymous_virtual_window=[0x40200000, 0x40240000],
        initial_configuration_owner="HIA", initial_paging_configuration_owner="HIA",
        initial_anonymous_configuration_owner="HIA", initial_memory_success_phase_owner="HIA",
        initial_user_entry_state_owner="HIA", initial_user_entry_counter_offset=104,
        initial_user_entry_stage_values=[0, 1], unexpected_return_guest_path_qualified=False,
        internal_user_entry_calls_directly_traced=False, internal_memory_commit_calls_directly_traced=False,
        internal_configuration_calls_directly_traced=False, internal_uname_calls_directly_traced=False,
        old_runtime_report_schema_claimed=False, old_validator_replaced=False,
        original_reports_rewritten=False, old_guest_credit_transferred=False,
        default_runtime_installed=False, full_linux_acceptance="HOLD")
    assert identity(path) == before
    assert identity(built["inputs"]["baseline"]["path"]) == built["inputs"]["baseline"]
    return view


def unconnected(view):
    """Verify the actual original 105 image for the two negative guest controls."""
    assert view["schema"] == SCHEMA and view["native_linked_object_count"] == 107
    original = view["retained_baseline_report"]
    assert identity(original["path"]) == original
    baseline = predecessor.verify(original["path"])
    assert baseline["source_report"] == original
    assert baseline["schema"] == predecessor.SCHEMA and baseline["native_linked_object_count"] == 105
    assert baseline["executable"]["image"] != view["executable"]["image"]
    assert baseline["memory_commit_binding"]["retained_native_call_binding"]["bridge"]["target_symbol"] == \
        "native_disk_init_usercopy_frame"
    assert composition.EXPORT not in baseline["physical_binding"]["symbols"]
    assert composition.OWNER not in baseline["physical_binding"]["symbols"]
    return baseline

CLOCK_SCHEMA = "heptakernel.runtime107-execution-clock.v1"


def clock_pairs(items):
    result = {}
    for name, value in items:
        assert name not in result, ("duplicate clock JSON field", name)
        result[name] = value
    return result


def clock_constant(raw):
    raise ValueError("non-finite execution clock JSON: " + raw)


def clock_json(raw):
    return json.loads(raw, object_pairs_hook=clock_pairs, parse_constant=clock_constant)


def canonical_clock_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def validate_clock_domain(domain):
    assert type(domain) is dict and set(domain) == {
        "schema", "clock", "boot_id", "time_namespace", "time_namespace_offsets"}
    assert domain["schema"] == CLOCK_SCHEMA + ".domain" and domain["clock"] == "CLOCK_MONOTONIC"
    assert type(domain["boot_id"]) is str and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", domain["boot_id"])
    namespace = domain["time_namespace"]
    assert type(namespace) is dict and set(namespace) == {"device", "inode"}
    assert type(namespace["device"]) is int and namespace["device"] >= 0
    assert type(namespace["inode"]) is int and namespace["inode"] > 0
    offsets = domain["time_namespace_offsets"]
    assert type(offsets) is dict and set(offsets) == {"monotonic", "boottime"}
    for value in offsets.values():
        assert type(value) is list and len(value) == 2
        assert all(type(number) is int for number in value)
        assert 0 <= value[1] < 1000000000
    return domain


def clock_domain():
    """Identify a Linux monotonic epoch, including time namespace offsets."""
    info = time.get_clock_info("monotonic")
    assert info.monotonic and not info.adjustable
    assert info.implementation == "clock_gettime(CLOCK_MONOTONIC)"
    namespace = os.stat("/proc/self/ns/time")
    offsets = {}
    for line in Path("/proc/self/timens_offsets").read_text().splitlines():
        name, seconds, nanoseconds = line.split()
        assert name not in offsets
        offsets[name] = [int(seconds), int(nanoseconds)]
    return validate_clock_domain(dict(schema=CLOCK_SCHEMA + ".domain",
        clock="CLOCK_MONOTONIC", boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        time_namespace=dict(device=namespace.st_dev, inode=namespace.st_ino),
        time_namespace_offsets=offsets))


def clock_subject(view):
    """Keep the historical timestamp as provenance, without comparing epochs."""
    assert "execution_clock" not in view
    count = view["native_linked_object_count"]
    assert type(count) is int and count in (105, 107)
    assert view["schema"] == (SCHEMA if count == 107 else predecessor.SCHEMA)
    historical = view["image_frozen_monotonic_ns"]
    assert type(historical) is int and historical > 0
    return dict(provider_schema=view["schema"], native_linked_object_count=count,
        source_report=view["source_report"], runtime_image=view["executable"]["image"],
        linked_image=view["executable"]["linked"],
        historical_image_frozen_monotonic_ns=historical,
        complete_provider_view_sha256=hashlib.sha256(canonical_clock_bytes(view)).hexdigest())


def validate_execution_clock_shape(record):
    assert type(record) is dict and set(record) == {
        "schema", "status", "clock_domain", "binding_started_monotonic_ns",
        "binding_completed_monotonic_ns", "subjects", "producer",
        "original_reports_rewritten", "historical_timestamps_compared_across_clock_domains",
        "new_guest_executions"}
    assert record["schema"] == CLOCK_SCHEMA and record["status"] == "BOUND"
    validate_clock_domain(record["clock_domain"])
    start, end = (record[name] for name in (
        "binding_started_monotonic_ns", "binding_completed_monotonic_ns"))
    assert type(start) is int and type(end) is int and 0 < start < end
    assert record["original_reports_rewritten"] is False
    assert record["historical_timestamps_compared_across_clock_domains"] is False
    assert type(record["new_guest_executions"]) is int and record["new_guest_executions"] == 0
    assert type(record["subjects"]) is dict and set(record["subjects"]) == {"runtime107", "unconnected105"}
    assert type(record["producer"]) is dict and set(record["producer"]) == {"python", "provider"}
    for receipt in record["producer"].values():
        assert type(receipt) is dict and set(receipt) == {"path", "bytes", "sha256"}
        assert type(receipt["path"]) is str and Path(receipt["path"]).is_absolute()
        assert type(receipt["bytes"]) is int and receipt["bytes"] > 0
        assert re.fullmatch("[0-9a-f]{64}", receipt["sha256"])
    return record


def validate_execution_clock(record, view, baseline):
    validate_execution_clock_shape(record)
    assert view["native_linked_object_count"] == 107 and baseline["native_linked_object_count"] == 105
    assert record["subjects"] == dict(runtime107=clock_subject(view), unconnected105=clock_subject(baseline))
    assert view["retained_baseline_report"] == baseline["source_report"]
    assert view["executable"]["image"] != baseline["executable"]["image"]
    return record


def freeze_execution_bindings(build_report):
    """Bind both original images in this process before recording its epoch."""
    domain = clock_domain()
    started = time.monotonic_ns()
    view = verify(build_report)
    baseline = unconnected(view)
    for subject in (view, baseline):
        for receipt in (subject["source_report"], subject["executable"]["linked"],
                        subject["executable"]["image"]):
            assert identity(receipt["path"]) == receipt
    producer = dict(python=identity(Path(sys.executable).resolve()), provider=identity(Path(__file__).resolve()))
    assert clock_domain() == domain
    completed = time.monotonic_ns()
    record = dict(schema=CLOCK_SCHEMA, status="BOUND", clock_domain=domain,
        binding_started_monotonic_ns=started, binding_completed_monotonic_ns=completed,
        subjects=dict(runtime107=clock_subject(view), unconnected105=clock_subject(baseline)),
        producer=producer, original_reports_rewritten=False,
        historical_timestamps_compared_across_clock_domains=False, new_guest_executions=0)
    validate_execution_clock(record, view, baseline)
    return view, baseline, record


def read_execution_clock(path, view, baseline, *, live=False):
    """Read one fixed receipt; saved aggregation never samples a new clock."""
    assert type(live) is bool
    path = Path(path).resolve()
    before = identity(path)
    assert before["bytes"] <= 1024 * 1024
    record = clock_json(path.read_bytes())
    validate_execution_clock(record, view, baseline)
    expected_producer = dict(python=identity(Path(sys.executable).resolve()),
                             provider=identity(Path(__file__).resolve()))
    assert record["producer"] == expected_producer
    if live:
        assert record["clock_domain"] == clock_domain(), "execution clock belongs to another epoch"
        assert time.monotonic_ns() > record["binding_completed_monotonic_ns"]
    assert identity(path) == before
    return record, before


def clock_views(path, view, baseline, *, live=False):
    record, receipt = read_execution_clock(path, view, baseline, live=live)
    extension = dict(receipt=receipt, record=record)
    return dict(view, execution_clock=extension), dict(baseline, execution_clock=extension)


def execution_views(build_report, clock_path, *, live=False):
    view = verify(build_report)
    baseline = unconnected(view)
    return clock_views(clock_path, view, baseline, live=live)


def execution_freeze(view):
    """Require a saved, image-bound local binding time; never replace history."""
    extension = view["execution_clock"]
    assert type(extension) is dict and set(extension) == {"receipt", "record"}
    record, receipt = extension["record"], extension["receipt"]
    validate_execution_clock_shape(record)
    original = {name: value for name, value in view.items() if name != "execution_clock"}
    role = "runtime107" if view["native_linked_object_count"] == 107 else "unconnected105"
    assert record["subjects"][role] == clock_subject(original)
    assert receipt["bytes"] <= 1024 * 1024 and identity(receipt["path"]) == receipt
    assert clock_json(Path(receipt["path"]).read_bytes()) == record
    assert identity(receipt["path"]) == receipt
    return record["binding_completed_monotonic_ns"]


def require_live_execution(view):
    completed = execution_freeze(view)
    assert clock_domain() == view["execution_clock"]["record"]["clock_domain"]
    assert time.monotonic_ns() > completed
    return completed


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.build_report), sort_keys=True))
