#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Expose the complete initial-task identity image and its retained runtime108."""
from __future__ import annotations
import hashlib,json,os,re,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Initial-task identity provider requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_initial_task_identity_runtime_v1 as composition
import disk_init_getrusage_nochild_runtime_provider_v1 as predecessor
import disk_init_initial_task_identity_capability_v1 as capability
SCHEMA="heptakernel.disk-init-initial-task-identity-runtime-provider.v1"
PROVIDER="initial-task-identity-on-getrusage109"
PREDECESSOR_PROVIDER_SHA="739737a5a7663351c7e909ad99735f4154c1598ffb97f6fc225747a812386772"
identity=composition.identity
CLOCK_CHANGES=[
    ("heptakernel.getrusage-nochild-runtime108-execution-clock.v1",
     "heptakernel.initial-task-identity-on-getrusage109-execution-clock.v1",1),
    ("count in (105, 108)","count in (108, 109)",1),
    ("SCHEMA if count == 108 else predecessor.SCHEMA","SCHEMA if count == 109 else predecessor.SCHEMA",1),
    ('{"runtime108", "unconnected105"}','{"runtime109", "unconnected108"}',1),
    ('view["native_linked_object_count"] == 108 and baseline["native_linked_object_count"] == 105',
     'view["native_linked_object_count"] == 109 and baseline["native_linked_object_count"] == 108',1),
    ("dict(runtime108=clock_subject(view), unconnected105=clock_subject(baseline))",
     "dict(runtime109=clock_subject(view), unconnected108=clock_subject(baseline))",2),
    ('role = "runtime108" if view["native_linked_object_count"] == 108 else "unconnected105"',
     'role = "runtime109" if view["native_linked_object_count"] == 109 else "unconnected108"',1),
]

def clock_derivation():
    previous=Path(predecessor.__file__).resolve()
    raw=previous.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==PREDECESSOR_PROVIDER_SHA
    original=b"CLOCK_SCHEMA = "+raw.split(b"\nCLOCK_SCHEMA = ",1)[1]
    expected=composition.author.transform(original,CLOCK_CHANGES)
    current=Path(__file__).resolve()
    observed=b"CLOCK_SCHEMA = "+current.read_bytes().split(b"\nCLOCK_SCHEMA = ",1)[1]
    assert observed==expected,"Complete execution-clock predecessor inverse differs"
    return dict(previous_provider=identity(previous),current_provider=identity(current),
                complete_clock_and_cli_tail_preserved=True,explicit_subjects=[109,108],
                original_reports_rewritten=False)

def verify(path):
    derivation=clock_derivation()
    path=Path(path).resolve();before=identity(path)
    built=composition.verify(path)
    assert built["schema"]==composition.SCHEMA and built["status"]=="BUILT"
    assert built["native_linked_object_count"]==109
    assert built["hia_compiler_invocations"]==built["new_native_calls"]==built["guest_executions"]==0
    assert all(built[name] is False for name in composition.FALSE_CLAIMS)
    original=composition.read(built["inputs"]["baseline"]["path"])
    assert original["status"]=="BUILT" and original["native_linked_object_count"]==108
    extension=built["inventory_extension"]
    assert (extension["original_native_objects"],extension["added_native_objects"],
            extension["current_native_objects"])==(108,1,109)
    for name in ("object_paths","object_sha256"):
        assert extension[name][:108]==original["inventory_extension"][name] and len(extension[name])==109
    executable=built["executable"];bound=executable["executable_binding"];proofs=built["proofs"]
    assert bound["total_native_object_count"]==109 and bound["original_native_objects_unchanged"]==108
    assert bound["appended_native_objects"]==1
    assert bound["complete_added_getrusage_text_and_metadata_bound"] is True
    assert bound["complete_initial_identity_text_and_metadata_bound"] is True
    assert bound["full_native_placement_reverified"] and bound["inventory_order_preserved"]
    assert [row["bits"] for row in bound["images"]]==[64,32]
    assert bound["images"][0]["native"]==bound["images"][1]["native"]
    rows=bound["images"][0]["native"]
    assert [row["path"] for row in rows]==extension["object_paths"]
    assert [row["object_sha256"] for row in rows]==extension["object_sha256"]
    for index,names,calls in zip(range(105,108),composition.retained.binding.EXPORTS,(3,1,0),strict=True):
        assert set(rows[index]["exports"])==names and len(rows[index]["relocations"])==calls
    assert set(rows[108]["exports"])==set(composition.component.EXPORTS) and rows[108]["relocations"]==[]
    assert rows[108]["abi_records"]==built["provider_binding"]["complete_identity_abi"]
    physical=proofs["physical_binding"];symbols=physical["symbols"]
    memory=proofs["cold_memory_binding"];paging=memory["paging_configuration_binding"]
    anonymous=memory["configuration_binding"];entry=proofs["user_entry_binding"]
    assert memory["physical_binding"]==paging["physical_binding"]==physical
    assert paging["configuration_binding"]==anonymous
    assert memory["schema"]==composition.cold_binding.SCHEMA and memory["assembly_calls_bound"]==27
    assert memory["changed_original_call_targets"]==["memory"]
    assert memory["retained_native_call_binding"]["bridge"]["target_symbol"]=="native_disk_init_usercopy_frame"
    assert entry["schema"]=="heptakernel.disk-init-initial-task-identity-entry-binding.v1"
    assert entry["status"]=="BOUND" and entry["total_transport_calls"]==30
    assert entry["complete_image_transport_calls"]==34
    assert entry["runtime_base"]==symbols["runtime_state"]==symbols["exec_fetch_context"]
    assert entry["runtime_bytes"]==512 and entry["stage_values"]==[0,1]
    assert entry["entry_full64_success_required"] and entry["timer_call_retained"] and entry["timer_full64_success_required"]
    assert entry["identity_full64_success_required"] and entry["identity_record_zero_initialized"]
    assert entry["identity_initialized_after_entry_begin_and_before_user"]
    assert entry["identity_boot_root_bytes"]==[512,32,256]
    assert entry["identity_boot_root_modes"]==["read","read","mut"]
    assert entry["identity_boot_root_addresses"]==[symbols["runtime_state"],symbols["system_context"]+79280,
                                                  symbols["initial_task_identity_owner"]]
    capacities=dict(boot_stack_proof=65536,fault_stack_proof=16384,syscall_stack_proof=262144,callback_stack_proof=262144)
    for name,capacity in capacities.items():
        proof=proofs[name]
        assert proof["status"]=="PASS" and proof["native_regions"]==109
        assert proof["configured_stack_bytes"]==capacity and proof["required_stack_bytes"]<=capacity
    assert proofs["syscall_stack_proof"]["callback"]["bridge_export"]=="native_disk_init_usercopy_frame"
    assert proofs["syscall_stack_proof"]["getrusage_component_full64_zero_required"]
    assert proofs["syscall_stack_proof"]["identity_status_full64_zero_required"]
    assert proofs["callback_stack_proof"]["ordinary_callback_ret_bound"]
    assert proofs["complete_observer_bytes"]["observer_source"]["native_objects"]==109
    workspace=proofs["separate_workspace_binding"]
    assert workspace["independent_owned_pages"]==1 and workspace["retained_owned_pages"]==2
    assert workspace["original_context_bytes"]==122880 and workspace["original_context_and_all_writable_offsets_retained"]
    first=workspace["old_kernel_end"]
    assert first==symbols["initial_task_identity_page"]==symbols["initial_task_identity_owner"]
    assert workspace["new_kernel_end"]==first+4096 and workspace["identity_owner"]==[first,first+256]
    reserve=workspace["reservation_binding"]
    assert reserve["permanent_pmm_exclusion"]==[0,0xc01000]
    assert reserve["identity_page"]==[first,first+4096]
    assert reserve["identity_owner"]==[first,first+256]
    assert len(reserve["retained_identity_page_walks"])==3
    assert all(row["effective_user"] is False and row["leaf_supervisor"] is True
               for row in reserve["retained_identity_page_walks"])
    checker=identity(Path(capability.__file__).resolve())
    nochild=capability.binding(built)
    assert nochild==built["nochild_capability"] and nochild["status"]=="BOUND"
    assert nochild["native_subject_calls"]==nochild["guest_executions"]==nochild["compiler_invocations"]==0
    assert identity(Path(capability.__file__).resolve())==checker
    frozen=executable["image_frozen_monotonic_ns"];assert type(frozen) is int and frozen>0
    view=dict(schema=SCHEMA,provider=PROVIDER,status="BUILT",runtime_qualified=False,
        native_linked_object_count=109,guest_executions=0,source_report=before,
        retained_baseline_report=built["inputs"]["baseline"],executable=executable,
        physical_binding=physical,configuration_binding=anonymous,paging_configuration_binding=paging,
        memory_commit_binding=memory,user_entry_binding=entry,separate_workspace_binding=workspace,
        nochild_capability=nochild,nochild_capability_checker=checker,provider_source_derivation=derivation,
        identity_state=dict(owner_address=first,owner_bytes=256,record_bytes=64,reserved_offset=208,
                            reserved_bytes=48,page_bytes=4096,process_address=symbols["system_context"]+79280,
                            process_bytes=32,current_export=composition.author.IDENTITY_CURRENT),
        stack_proofs={name:proofs[name] for name in capacities},image_frozen_monotonic_ns=frozen,
        artifact_manifest=built["artifact_manifest"],source_inputs=built["source_inputs"],
        native=dict(schema=SCHEMA+".inventory",linked_object_count=109,
            object_paths=extension["object_paths"],object_sha256=extension["object_sha256"],
            original_native_objects=108,added_native_objects=1,complete_loaded_native_bindings=rows),
        callback_export=composition.author.IDENTITY_FRAME,selector_export=composition.author.IDENTITY_SELECT,
        retained_getrusage_callback_export=composition.author.EXPORT,
        retained_getrusage_selector_export=composition.author.SELECT_EXPORT,
        legacy_callback_export="native_disk_init_usercopy_frame",anonymous_virtual_window=[0x40200000,0x40240000],
        initial_configuration_owner="HIA",initial_paging_configuration_owner="HIA",
        initial_anonymous_configuration_owner="HIA",initial_memory_success_phase_owner="HIA",
        initial_user_entry_state_owner="HIA",initial_user_entry_counter_offset=104,initial_user_entry_stage_values=[0,1],
        initial_identity_boot_record_owner="HIA",single_initial_task_only=True,CPU_time_sampled=False,
        unexpected_return_guest_path_qualified=False,internal_user_entry_calls_directly_traced=False,
        internal_memory_commit_calls_directly_traced=False,internal_configuration_calls_directly_traced=False,
        internal_getrusage_calls_directly_traced=False,internal_identity_calls_directly_traced=False,
        old_runtime_report_schema_claimed=False,old_validator_replaced=False,
        original_reports_rewritten=False,old_guest_credit_transferred=False,
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    assert identity(path)==before and identity(built["inputs"]["baseline"]["path"])==built["inputs"]["baseline"]
    return view

def unconnected(view):
    """Strictly rebind the complete runtime108, which has no identity record."""
    assert view["schema"]==SCHEMA and view["native_linked_object_count"]==109
    original=view["retained_baseline_report"]
    assert identity(original["path"])==original
    assert identity(Path(predecessor.__file__).resolve())["sha256"]==PREDECESSOR_PROVIDER_SHA
    baseline=predecessor.verify(original["path"])
    assert baseline["source_report"]==original
    assert baseline["schema"]==predecessor.SCHEMA and baseline["native_linked_object_count"]==108
    assert baseline["executable"]["image"]!=view["executable"]["image"]
    for name in (*composition.component.EXPORTS,"initial_task_identity_owner","initial_task_identity_page"):
        assert name not in baseline["physical_binding"]["symbols"]
    return baseline

CLOCK_SCHEMA = "heptakernel.initial-task-identity-on-getrusage109-execution-clock.v1"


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
    assert type(count) is int and count in (108, 109)
    assert view["schema"] == (SCHEMA if count == 109 else predecessor.SCHEMA)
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
    assert type(record["subjects"]) is dict and set(record["subjects"]) == {"runtime109", "unconnected108"}
    assert type(record["producer"]) is dict and set(record["producer"]) == {"python", "provider", "capability"}
    for receipt in record["producer"].values():
        assert type(receipt) is dict and set(receipt) == {"path", "bytes", "sha256"}
        assert type(receipt["path"]) is str and Path(receipt["path"]).is_absolute()
        assert type(receipt["bytes"]) is int and receipt["bytes"] > 0
        assert re.fullmatch("[0-9a-f]{64}", receipt["sha256"])
    return record


def validate_execution_clock(record, view, baseline):
    validate_execution_clock_shape(record)
    assert view["native_linked_object_count"] == 109 and baseline["native_linked_object_count"] == 108
    assert record["subjects"] == dict(runtime109=clock_subject(view), unconnected108=clock_subject(baseline))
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
    producer = dict(python=identity(Path(sys.executable).resolve()), provider=identity(Path(__file__).resolve()),
                    capability=identity(Path(capability.__file__).resolve()))
    assert clock_domain() == domain
    completed = time.monotonic_ns()
    record = dict(schema=CLOCK_SCHEMA, status="BOUND", clock_domain=domain,
        binding_started_monotonic_ns=started, binding_completed_monotonic_ns=completed,
        subjects=dict(runtime109=clock_subject(view), unconnected108=clock_subject(baseline)),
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
                             provider=identity(Path(__file__).resolve()),
                             capability=identity(Path(capability.__file__).resolve()))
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
    role = "runtime109" if view["native_linked_object_count"] == 109 else "unconnected108"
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
