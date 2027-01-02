#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete prepared-owner expectations for the original 19 umask workloads."""
from __future__ import annotations
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
if sys.flags.optimize or not __debug__:raise SystemExit("Prepared umask reference requires assertions")
import disk_init_prepared_shared_vm_guest_reference_v1 as prepared
import disk_init_umask_runtime109_guest_support_v1 as original
import disk_init_prepared_runtime120_umask_expected_v1 as retained_route
support,shared=prepared.support,prepared.shared
SUITES=("umask",)

def expected(fixture,symbols,initial,claimed,suite="umask"):
    assert suite=="umask"
    program=fixture["program"];rows=program["plan"];count=len(rows)
    assert rows==original.plan(program["variant"],count)
    assert type(program["actual_syscall_goal"]) is int and program["actual_syscall_goal"]==count
    assert 1<=count<=16
    legacy=original.expected(fixture,connected=True)
    complete=retained_route.expected(fixture,connected=True)
    result=prepared.expected(fixture,symbols,initial,claimed)
    for key in ("fs","private_request","state","context","data","stack","code"):
        assert result[key]==complete[key],("complete independently derived umask expectation",key)
    for key in ("fs","private_request","state","stack","code"):
        assert result[key]==legacy[key],("unchanged original umask owner",key)
    assert len(result["rows"])==len(complete["rows"])==len(legacy["rows"])==count
    identities=0
    for actual,independent,old in zip(result["rows"],complete["rows"],legacy["rows"],strict=True):
        for key in independent:
            assert actual[key]==independent[key],("complete independent public and private row",old["index"],key)
        for key in ("saved","user","private_request","fs","state"):
            assert actual[key]==old[key],("unchanged original per-call contract",old["index"],key)
        if old["number"]==39:
            assert actual["result"]==actual["signed_result"]==1
            assert old["signed_result"]==-38
            identities+=1
        else:
            for key in ("result","signed_result","raw_after","user_registers","adapter_request"):
                assert actual[key]==old[key],("unchanged original public return",old["index"],key)
    assert result["owners"]==result["initial_owners"] and len(result["owners"])==65600
    assert not result["physical"] and not any(result["owner_state"]["anonymous"]) and not any(result["owner_state"]["heap"])
    result.update(copy_plan_request=bytes(64),copy_plan=bytes(192),suite=suite,
        independently_compared_public_returns=count,explicit_prepared_pid_routes=identities,
        original_umask_calls_compared=sum(x["fs"]["selected"] for x in result["rows"]))
    return result
