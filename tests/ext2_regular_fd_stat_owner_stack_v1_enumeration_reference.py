#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Four-buffer lifting of the frozen regular golden cases and lifecycle models.

Only inactive model protocol padding is initialized to FRESH, before allocation.
Every actual called image/context/output value is then compared with a fresh
independent regular oracle. No active DIRENUM1 protocol may be erased, no native
function is called, and no old module/global is modified.
"""
from __future__ import annotations
import hashlib
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_dir_fd_stat_owner_v1_enumeration_reference as directory
import ext2_regular_fd_stat_owner_v1_reference as regular
import ext2_regular_fd_stat_owner_v1_cases as cases
fd=regular.owner
en=directory.enum_model
REGULAR_OPEN=regular.REGULAR_OPEN
PROTOCOL_BYTES=416
assert en.PROTOCOL==18784 and en.PROTOCOL+PROTOCOL_BYTES==fd.STAGE
INACTIVE_PROTOCOL=fd.context()[en.PROTOCOL:en.PROTOCOL+PROTOCOL_BYTES]
SYSTEM_BYTES=fd.poison(directory.SYSTEM,93)
NAMES=("regular-alias-reuse","directory-memory-regular-cross-kind")

def digest(raw):return hashlib.sha256(raw).hexdigest()

def fresh(raw):
    """Seed only the frozen model's inactive gap; never reset READY/DONE/FATAL."""
    if len(raw)!=directory.CONTEXT:return raw
    old=raw[en.PROTOCOL:en.PROTOCOL+PROTOCOL_BYTES]
    assert old in (INACTIVE_PROTOCOL,bytes(PROTOCOL_BYTES))
    result=raw[:en.PROTOCOL]+bytes(PROTOCOL_BYTES)+raw[en.PROTOCOL+PROTOCOL_BYTES:]
    assert en.protocol(result)=="FRESH"
    return result

def result(entry,inputs,linear_return,linear_payload):
    assert entry in regular.EXPORTS and len(inputs)==4
    if len(inputs[1])==directory.CONTEXT:directory.owner_phase_allowed(inputs[1])
    code,context,output=regular.oracle(entry,inputs[0],inputs[1],inputs[3],
        linear_return=linear_return,linear_payload=linear_payload)
    return code,(inputs[0],context,inputs[2],output)

def isolated_rows():
    count=0
    for original in cases.selected_cases():
        code,after,output=cases.check_case(original)
        inputs=(original["image"],fresh(original["context"]),SYSTEM_BYTES,original["output"])
        linear_return=original.get("linear_return")
        linear_payload=original.get("linear_payload")
        if linear_return is None:linear_return=0
        if linear_payload is None:linear_payload=b""
        actual,roots=result(original["exported"],inputs,linear_return,linear_payload)
        assert actual==code and roots==(inputs[0],fresh(after),inputs[2],output)
        count+=1
        yield dict(kind="isolated",scenario="regular-golden/"+original["name"],
            index=1,name=original["name"],exported=original["exported"],
            category="explicit-regular-golden",regular_case=True,
            before=inputs,input=inputs,patches=(),expected_return=code,expected_after=roots,
            linear_return=linear_return,linear_payload=linear_payload,
            copy_completion_scripted=False,isolated_completion_fields_model_established=False,
            golden_return=str(code),all_roots_unchanged=roots==inputs,
            original_context_sha256=digest(original["context"]),
            protocol_initialization="inactive model gap seeded FRESH before host allocation")
    assert count==189

def scenario_specs():
    return [dict(name="regular-lifecycle/"+name,original_name=name) for name in NAMES]

def trace(spec):
    assert spec in scenario_specs()
    number=0;current=None;image=None
    for original in cases.lifecycle_traces():
        if original["flow"]!=spec["original_name"]:
            if number:break
            continue
        number+=1
        inputs=(original["image"],fresh(original["context"]),SYSTEM_BYTES,original["output"])
        if number==1:
            assert original["exported"]==regular.INIT
            before=inputs;patches=();image=inputs[0]
        else:
            before=(image,fresh(original["before_context"]),SYSTEM_BYTES,original["output"])
            assert before==current
            patches=((1,0,inputs[1][:8]),(1,24,inputs[1][24:48]))
            assert directory.apply_patches(before,patches)==inputs
        code,after=result(original["exported"],inputs,original["linear_return"],original["linear_payload"])
        assert code==original["expected_return"]
        assert after==(image,fresh(original["expected_context"]),SYSTEM_BYTES,original["expected_output"])
        current=after
        yield dict(kind="call",scenario=spec["name"],index=number,name=original["name"],
            exported=original["exported"],regular_case=True,before=before,input=inputs,patches=patches,
            expected_return=code,expected_after=after,linear_return=original["linear_return"],
            linear_payload=original["linear_payload"],copy_completion_scripted=False,
            original_context_sha256=digest(original["context"]),
            protocol_initialization="once before native INIT; later request-only patches")
    assert number==dict(zip(NAMES,(19,23)))[spec["original_name"]] and current is not None
    yield dict(kind="summary",scenario=spec["name"],model_calls=number,
        final_buffers=current,final_stat_prefix=current[3][:144],
        complete_shared_directory_walk=False,regular_inode_lifecycle=True,
        immutable_image_sha256=digest(image),protocol_remains_fresh=True)

def initial_buffers(spec):
    first=next(trace(spec));assert first["index"]==1
    return first["before"]

def caller_input(before,row):
    assert row.get("regular_case") is True and row["kind"]=="call"
    assert row["exported"] in regular.EXPORTS and tuple(before)==row["before"]
    assert len(before)==4 and tuple(map(len,before[1:]))==(directory.CONTEXT,directory.SYSTEM,directory.STAT_OUTPUT)
    assert en.protocol(before[1])=="FRESH" and row["copy_completion_scripted"] is False
    shape=[(index,offset,len(raw)) for index,offset,raw in row["patches"]]
    assert shape==([] if row["exported"]==regular.INIT else [(1,0,8),(1,24,24)])
    after=directory.apply_patches(before,row["patches"])
    assert after==row["input"]
    return after

def validate_row(row):
    assert row.get("regular_case") is True
    if row["kind"]=="call":caller_input(row["before"],row)
    else:
        assert row["kind"]=="isolated" and row["category"]=="explicit-regular-golden"
        assert row["before"]==row["input"] and row["patches"]==()
    code,after=result(row["exported"],row["input"],row["linear_return"],row["linear_payload"])
    assert code==row["expected_return"] and after==row["expected_after"]
    if row["kind"]=="isolated":assert str(code)==row["golden_return"]
    assert after[0]==row["input"][0] and after[2]==row["input"][2]
    return code,after

def binding():
    assert cases.reference is regular and regular.owner is directory.fd is fd
    assert regular.previous is directory.stat_model
    assert regular.oracle.__globals__ is vars(regular)
    assert cases.selected_cases.__globals__ is vars(cases)
    assert cases.lifecycle_traces.__globals__ is vars(cases)
    assert directory.expected.__globals__ is vars(directory)
    return dict(owner_operations=list(regular.EXPORTS),regular_golden_cases=189,
        regular_continuous_steps=42,regular_lifecycle_sequences=2,
        inactive_protocol_span=[en.PROTOCOL,en.PROTOCOL+PROTOCOL_BYTES],
        inactive_protocol_sha256=digest(INACTIVE_PROTOCOL),
        active_protocol_erasure_allowed=False,system_bytes=directory.SYSTEM,
        model_preparation_only=True,native_setup_credit=False,
        existing_oracles_or_module_globals_modified=False)
