#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently observe the three owned pages in retained runtime109 guests."""
from __future__ import annotations
import hashlib, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Retained identity pages require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_runtime_support as support
import test_disk_init_anon_runtime as anon
import test_disk_init_mprotect_runtime as mprotect
import disk_init_usercopy_runtime_support as usercopy
import disk_init_initial_task_identity_v1_guest_oracle as mapping_oracle
SCHEMA = "heptakernel.initial-task-identity-retained-pages.v1"
PROVIDER_SCHEMA = "heptakernel.disk-init-initial-task-identity-runtime-provider.v1"
ORACLE_SHA = "cace95d1f2cb372f4e75ed6945bb70ecbd52001f35bf50249d62430fbf3e885f"
IDENTITIES = (39, 110, 186)
words, sha = support.words, support.sha
RECORD = b"HIAID001" + words(1, 1, 1, 0, 1, 1, 0)

def plan(suite, variant):
    assert suite in ("runtime", "anon", "mprotect", "usercopy") and variant in ("a", "b")
    if suite == "runtime":
        rows = support.stimulus(variant)
    else:
        rows = {"anon":anon, "mprotect":mprotect, "usercopy":usercopy}[suite].plan(variant)
    assert rows and all((row["nr"] & 0xffffffff) != 98 for row in rows)
    assert all((row["nr"] & 0xffffffff) not in (110, 186, 60, 231) for row in rows)
    return rows

def source_binding():
    import author_disk_init_initial_task_identity_retained_v1 as author
    originals = author.originals()
    path = Path(mapping_oracle.__file__).resolve()
    assert sha(path.read_bytes()) == ORACLE_SHA
    schedules = {}
    total = 0
    for suite in ("runtime", "anon", "mprotect", "usercopy"):
        schedules[suite] = {}
        for variant in ("a", "b"):
            rows = plan(suite, variant)
            query_count = sum((row["nr"] & 0xffffffff) in IDENTITIES for row in rows)
            schedules[suite][variant] = dict(plan_rows=len(rows), identity_queries=query_count,
                                            final_number=rows[-1]["nr"] & 0xffffffff)
            total += 2 * query_count
    assert total == 32
    assert sum(schedules["anon"][v]["identity_queries"] for v in ("a","b")) * 2 == 18
    assert sum(schedules["mprotect"][v]["identity_queries"] for v in ("a","b")) * 2 == 12
    assert sum(schedules["usercopy"][v]["identity_queries"] for v in ("a","b")) * 2 == 2
    return dict(schema=SCHEMA+".source-binding",status="SOURCE_CHECK_PASS",
                original_sources=originals,observer=support.identity(__file__),
                mapping_observer=support.identity(path),schedules=schedules,
                planned_identity_queries=total,retained_program_bytes_unchanged=True,
                returned_identity_expectations_unchanged=True,guest_executions=0)

def expected_owner(suite, case, program):
    rows = plan(suite, case["variant"])
    assert program["plan"] == rows
    goal = (66 if case["variant"] == "a" else 88) if suite == "runtime" else len(rows)
    assert program["actual_syscall_goal"] == goal
    if case["kind"] != "positive":
        return bytes(256), [], None
    owner = bytearray(RECORD + bytes(192))
    queries = []
    last_legacy = None
    for index in range(goal):
        request = rows[index % len(rows)]
        number = request["nr"] & 0xffffffff
        if number not in IDENTITIES:
            last_legacy = dict(index=index, number=number, full_number=request["nr"])
            continue
        assert number == 39
        registers = dict(support.raw.SEEDS,rax=request["nr"],
            rdi=request["rdi"],rsi=request["rsi"],rdx=request["rdx"],r10=request["r10"],
            rcx=program["symbols"]["user_return"],r11=0x202,rsp=support.USER_RSP)
        if suite != "runtime":
            registers.update(r8=request["r8"],r9=request["r9"])
        saved = words(*(registers[name] for name in support.raw.SAVED_ORDER))
        assert len(saved) == 128
        owner[64:80] = words(1, 1)
        owner[80:208] = saved
        queries.append(dict(index=index,number=number,full_number=request["nr"],
                            expected_result=1,saved_sha256=sha(saved)))
    assert len(owner) == 256 and owner[208:] == bytes(48)
    return bytes(owner), queries, last_legacy

def observe(suite, case, result, view):
    assert view["schema"] == PROVIDER_SCHEMA and view["native_linked_object_count"] == 109
    assert result["status"] == "PASS" and result["case"] == case
    machine, symbols = result["machine"], view["physical_binding"]["symbols"]
    row = machine["dumps"]["kernel-memory"]
    path = Path(row["file"]["path"])
    raw = path.read_bytes()
    assert support.identity(path) == row["file"]
    assert row["address"] == symbols["__kernel_start"]
    assert len(raw) == row["bytes"] == symbols["__kernel_end"] - symbols["__kernel_start"]
    def at(address,size):
        start = address - row["address"]
        assert 0 <= start and start + size <= len(raw)
        return raw[start:start+size]
    first = symbols["getrusage_nochild_pages"]
    owner_address = symbols["initial_task_identity_owner"]
    assert first + 8192 == symbols["getrusage_nochild_pages_end"] == owner_address
    assert owner_address == symbols["initial_task_identity_page"]
    assert symbols["initial_task_identity_owner_end"] == owner_address + 256
    assert symbols["initial_task_identity_page_end"] == symbols["__kernel_end"] == owner_address + 4096
    assert symbols["process_state"] == symbols["system_context"] + 79280
    owner,queries,last_legacy = expected_owner(suite,case,result["program"])
    support.compare(at(first,8192),bytes(8192),"complete retained CHILDREN workspace and padding")
    support.compare(at(owner_address,4096),owner+bytes(3840),"complete boot-owned identity page")
    support.compare(at(symbols["process_state"],32),bytes(32),"retained active initial task state")
    positive = case["kind"] == "positive"
    assert (owner[:64] == RECORD) is positive
    mapping = None
    if positive:
        observation = result["observations"]
        mapping = mapping_oracle.owned_page_mapping(at,symbols,machine["cpu"],
            view["separate_workspace_binding"],observation["native_pmm"],
            observation["native_user_paging"])
        assert len(mapping["mappings"]) == 12
    assert path.read_bytes() == raw and support.identity(path) == row["file"]
    return dict(schema=SCHEMA,status="PASS",suite=suite,case=case["name"],
                identity_record_initialized=positive,preentry_identity_page_untouched=not positive,
                complete_identity_page_bytes_compared=4096,identity_owner_bytes_compared=256,
                complete_retained_getrusage_pages_bytes_compared=8192,
                identity_owner_sha256=sha(owner),identity_page_sha256=sha(owner+bytes(3840)),
                retained_getrusage_pages_sha256=sha(bytes(8192)),
                identity_queries=len(queries),identity_query_inputs=queries,last_legacy_capture=last_legacy,
                returned_identity_results_checked_by_complete_original_user_oracle=True,
                identity_from_persistent_kernel_record=True,
                current_export_directly_invoked=False,active_process_bytes_compared=32,
                actual_three_page_mappings=mapping,actual_kernel_dump=row["file"],
                guest_memory_or_registers_modified=False,guest_executions=0)

def totals(results,complete):
    rows = [row["identity_ownership_observation"] for row in results]
    assert all(row["status"] == "PASS" and row["schema"] == SCHEMA for row in rows)
    value = dict(identity_queries=sum(row["identity_queries"] for row in rows),
        initialized_identity_records=sum(row["identity_record_initialized"] for row in rows),
        preentry_zero_identity_pages=sum(row["preentry_identity_page_untouched"] for row in rows),
        complete_identity_page_bytes_compared=sum(row["complete_identity_page_bytes_compared"] for row in rows),
        complete_retained_getrusage_pages_bytes_compared=sum(row["complete_retained_getrusage_pages_bytes_compared"] for row in rows),
        actual_supervisor_page_walks=sum(len(row["actual_three_page_mappings"]["mappings"]) if row["actual_three_page_mappings"] else 0 for row in rows))
    if complete:
        assert len(rows) == 24
        assert value == dict(identity_queries=32,initialized_identity_records=16,
            preentry_zero_identity_pages=8,complete_identity_page_bytes_compared=24*4096,
            complete_retained_getrusage_pages_bytes_compared=24*8192,actual_supervisor_page_walks=16*12)
    return value
