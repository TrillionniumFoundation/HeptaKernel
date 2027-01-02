#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full prepared-owner observations for the unchanged four default workloads."""
from __future__ import annotations
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm
import disk_init_prepared_shared_vm_guest_observer_helpers_v1 as retained
import disk_init_prepared_heap_observer_helpers_v1 as scalar
import disk_init_prepared_runtime120_default_reference_v1 as oracle

if sys.flags.optimize or not __debug__:
    raise SystemExit("Prepared default observations require assertions")
compare, words, sha = support.compare, support.words, support.sha
early_observe_paging = retained.early_observe_paging


def expected_from_fixture(symbols, fixture, get, low, extra, suite):
    loader = pmm.parse_handoff(low,extra,get("boot_request",32),get("boot_work",16384),True)
    initial,claimed = pmm.expected_user_memory(loader,symbols)
    value = oracle.expected(fixture,symbols,initial,claimed,suite)
    packed = value if suite == "runtime" else value["prepared"]
    packed["suite"] = suite
    return loader,initial,claimed,value,packed


def runtime_expectation(symbols, fixture, get, low, extra, admitted, positive):
    assert type(admitted) is bool and type(positive) is bool and (admitted or not positive)
    if not positive:
        return None
    return expected_from_fixture(symbols,fixture,get,low,extra,"runtime")[-1]


def owner_observation(get, symbols, prepared):
    result = retained.owner_observation(get,symbols,prepared)
    expected = prepared["owners"]
    actual = get("anon_context",65600)
    for offset in (32768,36864):
        for index in range(512):
            a,b = struct.unpack_from("<Q",actual,offset+index*8)[0],struct.unpack_from("<Q",expected,offset+index*8)[0]
            if b & 1:
                assert a & b & 0x60 == b & 0x60, ("authored hardware access missing",offset,index,a,b)
            else:
                assert a == b, ("nonpresent leaf retains exact authored history",offset,index)
    state = prepared["owner_state"]
    assert state == oracle.shared.owner_model(expected)
    result.update(live_pages=sum(bool(pa) for pa in state["anonymous"]),
        generation=state["anonymous_generation"],
        published_transitions=state["anonymous_generation"]-1,
        required_authored_hardware_ad_bits_compared=True,
        complete_owner_and_private_bytes_compared=65600)
    return result


def extended_observation(at, get, symbols, prepared, admitted, positive, pmm_report):
    if not positive:
        return retained.extended_observation(at,get,symbols,prepared,admitted,positive,pmm_report)
    result = scalar.extended_observation(at,get,symbols,prepared,admitted,positive,pmm_report)
    result.update(complete_shared_owner_bytes_compared=65600,
        private_copy_plan_request_bytes_compared=64,private_copy_plan_bytes_compared=192,
        complete_system_context_extent=122880,suite=prepared["suite"])
    return result


def read_loader(machine,symbols):
    row = machine["dumps"]["kernel-memory"]
    memory = Path(row["file"]["path"]).read_bytes()
    assert row["address"] == symbols["__kernel_start"]
    assert len(memory) == row["bytes"] and support.identity(row["file"]["path"]) == row["file"]
    def at(address,size):
        offset = address-row["address"]
        assert 0 <= offset and offset+size <= len(memory)
        return memory[offset:offset+size]
    def get(name,size):
        return at(symbols[name],size)
    low = Path(machine["dumps"]["low-memory"]["file"]["path"]).read_bytes()
    extra = Path(machine["dumps"]["extra-metadata"]["file"]["path"]).read_bytes()
    return at,get,low,extra


def usercopy_predictions(machine,symbols,fixture):
    at,get,low,extra = read_loader(machine,symbols)
    loader,initial,claimed,value,packed = expected_from_fixture(
        symbols,fixture,get,low,extra,"usercopy")
    return loader,initial,claimed,value


def dynamic_label(suite,index,physical):
    return f"usercopy-anonymous-{physical:08x}" if suite == "usercopy" else "prepared-default-frame-"+str(index)


def dump_frames(fixture,suite,positive):
    assert suite in oracle.SUITES and type(positive) is bool
    def dump(monitor,machine,symbols,output):
        at,get,low,extra = read_loader(machine,symbols)
        proof = support.handoff(low,extra,get("boot_request",32),get("boot_work",16384))
        admitted = proof["result"] == 0
        pages,physical = None,{}
        if admitted:
            loader = pmm.parse_handoff(low,extra,get("boot_request",32),get("boot_work",16384),True)
            initial,claimed = pmm.expected_user_memory(loader,symbols)
            pages = list(claimed["physical_pages"])
            if positive:
                value = oracle.expected(fixture,symbols,initial,claimed,suite)
                packed = value if suite == "runtime" else value["prepared"]
                physical = packed["physical"]
            for name,address in zip(support.USER_FRAME_NAMES,pages,strict=True):
                label = "allocated-user-"+name
                machine["dumps"][label] = monitor.dump(address,4096,Path(output)/(label+".bin"))
            for index,address in enumerate(sorted(physical)):
                label = dynamic_label(suite,index,address)
                machine["dumps"][label] = monitor.dump(address,4096,Path(output)/(label+".bin"))
        machine["user_memory_dump_prediction"] = dict(physical_pages=pages,
            dynamic_pages=sorted(physical),bytes=(24576 if pages is not None else 0)+len(physical)*4096,
            from_actual_loader_records_and_independent_allocator=True,
            from_native_claim_receipt=False,from_observed_native_pointers=False,
            includes_released_dynamic_pages=True,suite=suite)
    return dump


def observe_dynamic_frames(machine,prepared):
    wanted = {} if prepared is None else prepared["physical"]
    suite = "runtime" if prepared is None else prepared["suite"]
    expected_names = {dynamic_label(suite,index,address) for index,address in enumerate(sorted(wanted))}
    records = {name:row for name,row in machine["dumps"].items()
        if name.startswith("prepared-default-frame-") or name.startswith("usercopy-anonymous-")}
    assert set(records) == expected_names
    rows = []
    for index,address in enumerate(sorted(wanted)):
        row = records[dynamic_label(suite,index,address)]
        assert row["address"] == address and row["bytes"] == 4096
        assert support.identity(row["file"]["path"]) == row["file"]
        raw = Path(row["file"]["path"]).read_bytes()
        compare(raw,wanted[address],"whole independently predicted retained dynamic physical page")
        rows.append(dict(address=address,bytes=4096,sha256=sha(raw)))
    return dict(status="PASS",frames=rows,complete_bytes_compared=len(rows)*4096,
        physical_addresses_from_loader_and_authored_requests=True,
        observed_native_pointers_used_as_expected=False,includes_released_pages=bool(rows))


observe_heap_frames = observe_dynamic_frames
