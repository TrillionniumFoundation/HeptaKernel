#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Unchanged complete prepared observations with an explicit umask prediction."""
from __future__ import annotations
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
if sys.flags.optimize or not __debug__:raise SystemExit("Prepared umask observations require assertions")
import disk_init_prepared_runtime120_default_observer_helpers_v1 as retained
import disk_init_prepared_runtime120_umask_reference_v1 as oracle
support,pmm=retained.support,retained.pmm
read_loader=retained.read_loader
owner_observation=retained.owner_observation
extended_observation=retained.extended_observation
observe_dynamic_frames=retained.observe_dynamic_frames

def expectation(symbols,fixture,get,low,extra):
    loader=pmm.parse_handoff(low,extra,get("boot_request",32),get("boot_work",16384),True)
    initial,claimed=pmm.expected_user_memory(loader,symbols)
    return oracle.expected(fixture,symbols,initial,claimed)

def dump_frames(fixture,suite,positive):
    assert suite=="umask" and positive is True
    def dump(monitor,machine,symbols,output):
        at,get,low,extra=read_loader(machine,symbols)
        prepared=expectation(symbols,fixture,get,low,extra)
        loader=pmm.parse_handoff(low,extra,get("boot_request",32),get("boot_work",16384),True)
        _,claimed=pmm.expected_user_memory(loader,symbols)
        pages=list(claimed["physical_pages"])
        assert len(pages)==6 and len(set(pages))==6 and prepared["physical"]=={}
        for name,address in zip(support.USER_FRAME_NAMES,pages,strict=True):
            label="allocated-user-"+name
            machine["dumps"][label]=monitor.dump(address,4096,Path(output)/(label+".bin"))
        machine["user_memory_dump_prediction"]=dict(physical_pages=pages,dynamic_pages=[],
            bytes=24576,from_actual_loader_records_and_independent_allocator=True,
            from_native_claim_receipt=False,from_observed_native_pointers=False,
            includes_released_dynamic_pages=True,suite=suite)
    return dump
