#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lift typed-read fixtures into the retained four-buffer ordinary host contract.

The complete previous seek adapter is delegated without changing its module
globals. New read/pread64 calls use image/context/output; system is unchanged.
Only inactive protocol padding is seeded before host allocation.
"""
from __future__ import annotations
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_regular_fd_seek_owner_v1_enumeration_reference as previous
import ext2_regular_read_owner_v1_reference as read_reference
import ext2_regular_read_owner_v1_cases as read_cases
directory,fd,en=previous.directory,previous.fd,previous.en
regular,cases,seek_cases=previous.regular,previous.cases,previous.seek_cases
REGULAR_OPEN=previous.REGULAR_OPEN
READ=read_reference.EXPORT
SYSTEM_BYTES=previous.SYSTEM_BYTES
PROTOCOL_BYTES=previous.PROTOCOL_BYTES
INACTIVE_PROTOCOL=previous.INACTIVE_PROTOCOL
fresh=previous.fresh
digest=previous.digest
READ_NAMES=("shared-independent-reuse","mixed-kinds")

def result(entry,inputs,linear_return,linear_payload):
    if entry!=READ:return previous.result(entry,inputs,linear_return,linear_payload)
    assert len(inputs)==4
    if len(inputs[1])==directory.CONTEXT:directory.owner_phase_allowed(inputs[1])
    code,context,output=read_reference.oracle(inputs[0],inputs[1],inputs[3])
    return code,(inputs[0],context,inputs[2],output)

def read_isolated_rows():
    count=0
    for original in read_cases.selected_cases():
        code,context,output=read_cases.check_case(original)
        inputs=(original["image"],fresh(original["context"]),SYSTEM_BYTES,original["output"])
        actual,roots=result(READ,inputs,0,b"")
        assert actual==code and roots==(inputs[0],fresh(context),inputs[2],output)
        count+=1
        yield dict(kind="isolated",scenario="read-golden/"+original["name"],
            index=1,name=original["name"],exported=READ,category="explicit-read-golden",
            regular_case=True,read_v1_case=True,read_subject_call=True,
            before=inputs,input=inputs,patches=(),expected_return=code,expected_after=roots,
            linear_return=0,linear_payload=b"",copy_completion_scripted=False,
            isolated_completion_fields_model_established=False,
            golden_return=str(code),all_roots_unchanged=roots==inputs,
            original_context_sha256=digest(original["context"]),
            original_read_category=original["category"],
            protocol_initialization="inactive model gap seeded FRESH before host allocation",
            image_origin=original["origin"])
    assert count==689

def isolated_rows():
    yield from previous.isolated_rows()
    yield from read_isolated_rows()

def read_scenario_specs():
    return [dict(name="read-lifecycle/"+name,original_name=name,cohort="read-v1")
            for name in READ_NAMES]

def scenario_specs():
    return previous.scenario_specs()+read_scenario_specs()

def apply_read_request(before,patches,entry):
    """Only a complete declared request patch on the retained context root."""
    assert entry in (*regular.EXPORTS,READ) and len(before)==4
    assert tuple(map(len,before[1:]))==(directory.CONTEXT,directory.SYSTEM,directory.STAT_OUTPUT)
    assert en.protocol(before[1])=="FRESH"
    shape=[(root,offset,len(raw)) for root,offset,raw in patches]
    wanted=[] if entry==regular.INIT else [(1,0,8),(1,24,32 if entry==READ else 24)]
    assert shape==wanted
    context=bytearray(before[1])
    for root,offset,raw in patches:
        assert root==1 and isinstance(raw,bytes)
        context[offset:offset+len(raw)]=raw
    assert len(context)==len(before[1])
    return before[0],bytes(context),before[2],before[3]

def read_trace(spec):
    assert spec in read_scenario_specs()
    matches=[trace for trace in read_cases.lifecycle_traces()
             if trace["name"]==spec["original_name"]]
    assert len(matches)==1
    source=matches[0];current=None;image=None;number=0;read_count=0;setup_count=0
    for original in source["steps"]:
        number+=1
        entry=original["exported"]
        inputs=(original["image"],fresh(original["context"]),SYSTEM_BYTES,original["output"])
        if number==1:
            assert entry==regular.INIT
            before=inputs;patches=();image=inputs[0]
        else:
            assert current is not None and image==inputs[0]
            before=current
            request_end=56 if entry==READ else 48
            patches=((1,0,inputs[1][:8]),(1,24,inputs[1][24:request_end]))
            assert apply_read_request(before,patches,entry)==inputs
        linear_return=original.get("linear_return")
        linear_payload=original.get("linear_payload")
        if linear_return is None:linear_return=0
        if linear_payload is None:linear_payload=b""
        code,after=result(entry,inputs,linear_return,linear_payload)
        assert code==original["expected_result"]
        assert after==(image,fresh(original["expected_context"]),SYSTEM_BYTES,original["expected_output"])
        current=after
        is_read=entry==READ;read_count+=int(is_read);setup_count+=int(not is_read)
        assert is_read or entry in regular.EXPORTS
        yield dict(kind="call",scenario=spec["name"],index=number,name=original["name"],
            exported=entry,regular_case=True,read_v1_case=True,read_subject_call=is_read,
            before=before,input=inputs,patches=patches,expected_return=code,expected_after=after,
            linear_return=linear_return,linear_payload=linear_payload,
            copy_completion_scripted=False,
            original_context_sha256=digest(original["context"]),
            original_read_category=original["category"],
            protocol_initialization="once before native INIT; later request-only patches",
            image_origin=original["origin"])
    assert number==dict(zip(READ_NAMES,(27,21)))[spec["original_name"]]
    assert current is not None and image is not None
    assert current==(image,fresh(source["final_context"]),SYSTEM_BYTES,source["final_output"])
    yield dict(kind="summary",scenario=spec["name"],model_calls=number,
        final_buffers=current,final_stat_prefix=current[3][:144],
        complete_shared_directory_walk=False,regular_inode_lifecycle=True,
        read_v1_lifecycle=True,new_read_entry_calls=read_count,old_owner_setup_calls=setup_count,
        immutable_image_sha256=digest(image),protocol_remains_fresh=True)

def trace(spec):
    if spec.get("cohort")=="read-v1":yield from read_trace(spec)
    else:yield from previous.trace(spec)

def initial_buffers(spec):
    first=next(trace(spec));assert first["index"]==1
    return first["before"]

def caller_input(before,row):
    if row.get("read_v1_case") is not True:return previous.caller_input(before,row)
    assert row["regular_case"] is True and row["kind"]=="call"
    assert row["exported"] in (*regular.EXPORTS,READ) and tuple(before)==row["before"]
    assert len(before)==4 and tuple(map(len,before[1:]))==(directory.CONTEXT,directory.SYSTEM,directory.STAT_OUTPUT)
    assert en.protocol(before[1])=="FRESH" and row["copy_completion_scripted"] is False
    shape=[(index,offset,len(raw)) for index,offset,raw in row["patches"]]
    wanted=[] if row["exported"]==regular.INIT else [(1,0,8),(1,24,32 if row["exported"]==READ else 24)]
    assert shape==wanted
    after=apply_read_request(before,row["patches"],row["exported"])
    assert after==row["input"]
    return after

def validate_row(row):
    if row.get("read_v1_case") is not True:return previous.validate_row(row)
    assert row["regular_case"] is True and row["read_subject_call"]==(row["exported"]==READ)
    if row["kind"]=="call":caller_input(row["before"],row)
    else:
        assert row["kind"]=="isolated" and row["category"]=="explicit-read-golden"
        assert row["exported"]==READ and row["before"]==row["input"] and row["patches"]==()
    code,after=result(row["exported"],row["input"],row["linear_return"],row["linear_payload"])
    assert code==row["expected_return"] and after==row["expected_after"]
    if row["kind"]=="isolated":assert str(code)==row["golden_return"]
    assert after[0]==row["input"][0] and after[2]==row["input"][2]
    return code,after

def binding():
    old=previous.binding()
    assert previous.directory is directory and previous.fd is fd and previous.en is en
    assert read_reference.previous is regular and read_reference.owner is fd
    assert read_cases.reference is read_reference and read_cases.previous is regular
    assert read_cases.regular_cases is cases
    assert read_reference.oracle.__globals__ is vars(read_reference)
    assert read_reference.mapping_plan.__globals__ is vars(read_reference)
    assert read_cases.selected_cases.__globals__ is vars(read_cases)
    assert read_cases.lifecycle_traces.__globals__ is vars(read_cases)
    assert read_cases.check_case.__globals__ is vars(read_cases)
    assert previous.result.__globals__ is vars(previous)
    assert previous.isolated_rows.__globals__ is vars(previous)
    assert previous.trace.__globals__ is vars(previous)
    return dict(previous_seek_adapter=old,read_operation=READ,
        new_read_golden_cases=689,new_read_continuous_steps=48,
        new_read_entry_calls_in_flows=23,old_owner_setup_calls_in_read_flows=25,
        new_read_lifecycle_sequences=2,read_view_indices=[0,1,3],
        immutable_image_required_for_typed_lifetime=True,
        system_unchanged=True,model_preparation_only=True,native_setup_credit=False,
        existing_oracles_or_module_globals_modified=False)
