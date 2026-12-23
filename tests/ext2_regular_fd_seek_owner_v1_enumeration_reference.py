#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Four-buffer ordinary seek lifting: 181 retained goldens, 152 seeks, 90 flow calls.

The original 509 directory cases are routed separately by the host runner.
Only exact inactive protocol padding is initialized before allocation. Old
regular flows retain every byte; one zero-position SET return changes from
EOPNOTSUPP to success. No old oracle module or global is modified.
"""
from __future__ import annotations
import hashlib
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_dir_fd_stat_owner_v1_enumeration_reference as directory
import ext2_regular_fd_seek_owner_v1_reference as regular
import ext2_regular_fd_seek_owner_v1_cases as seek_cases
import ext2_regular_fd_stat_owner_v1_cases as cases
fd=regular.owner
en=directory.enum_model
REGULAR_OPEN=regular.REGULAR_OPEN
PROTOCOL_BYTES=416
assert en.PROTOCOL==18784 and en.PROTOCOL+PROTOCOL_BYTES==fd.STAGE
INACTIVE_PROTOCOL=fd.context()[en.PROTOCOL:en.PROTOCOL+PROTOCOL_BYTES]
SYSTEM_BYTES=fd.poison(directory.SYSTEM,93)
NAMES=("regular-alias-reuse","directory-memory-regular-cross-kind")
SEEK_NAMES=("regular-seek-alias-reuse","regular-seek-directory-memory-replacement")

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
    counts=[0,0]
    for is_seek,iterator in ((False,seek_cases.legacy_cases()),(True,seek_cases.selected_cases())):
        for original in iterator:
            code,after,output=(seek_cases.check_case(original) if is_seek else cases.check_case(original))
            assert (original.get("seek_v1_case") is True)==is_seek
            inputs=(original["image"],fresh(original["context"]),SYSTEM_BYTES,original["output"])
            linear_return=original.get("linear_return")
            linear_payload=original.get("linear_payload")
            if linear_return is None:linear_return=0
            if linear_payload is None:linear_payload=b""
            actual,roots=result(original["exported"],inputs,linear_return,linear_payload)
            assert actual==code and roots==(inputs[0],fresh(after),inputs[2],output)
            counts[int(is_seek)]+=1
            yield dict(kind="isolated",scenario=("seek-golden/" if is_seek else "regular-golden/")+original["name"],
                index=1,name=original["name"],exported=original["exported"],
                category="explicit-seek-golden" if is_seek else "explicit-regular-golden",
                regular_case=True,seek_v1_case=is_seek,
                before=inputs,input=inputs,patches=(),expected_return=code,expected_after=roots,
                linear_return=linear_return,linear_payload=linear_payload,
                copy_completion_scripted=False,isolated_completion_fields_model_established=False,
                golden_return=str(code),all_roots_unchanged=roots==inputs,
                original_context_sha256=digest(original["context"]),
                protocol_initialization="inactive model gap seeded FRESH before host allocation")
    assert counts==[181,152]

def scenario_specs():
    return ([dict(name="regular-lifecycle/"+name,original_name=name,cohort="legacy-regular") for name in NAMES]+
            [dict(name="seek-lifecycle/"+name,original_name=name,cohort="seek-v1") for name in SEEK_NAMES])

def legacy_return(original,inputs,code,after):
    """The sole old-flow result delta is a zero-position SET with no state write."""
    if original["name"]!="regular-alias-reuse-05":
        assert code==original["expected_return"]
        return False
    assert original["exported"]==regular.DISPATCH
    assert original["expected_return"]==(-95&fd.MASK) and code==0
    assert (fd.get(inputs[1]),fd.get(inputs[1],24),fd.get(inputs[1],32),fd.get(inputs[1],40))==(8,0,0,0)
    state=fd.decode(inputs[1][fd.STATE:fd.STATE+fd.STATE_BYTES])
    index=state["fd"][0][1]-1
    assert 0<=index<8 and state["ofd"][index][2]==0
    assert fd.get(inputs[1],fd.ROWS+64*index)==3
    assert after==inputs and original["expected_context"]==original["context"]
    return True

def trace(spec):
    assert spec in scenario_specs()
    is_seek=spec["cohort"]=="seek-v1"
    assert is_seek or spec["cohort"]=="legacy-regular"
    iterator=seek_cases.lifecycle_traces() if is_seek else cases.lifecycle_traces()
    number=0;current=None;image=None;versioned=0
    for original in iterator:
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
        if is_seek:
            assert code==original["expected_return"]
            changed=False
        else:
            changed=legacy_return(original,inputs,code,after)
            versioned+=int(changed)
        assert after==(image,fresh(original["expected_context"]),SYSTEM_BYTES,original["expected_output"])
        current=after
        yield dict(kind="call",scenario=spec["name"],index=number,name=original["name"],
            exported=original["exported"],regular_case=True,seek_v1_case=is_seek,
            before=before,input=inputs,patches=patches,
            expected_return=code,expected_after=after,linear_return=original["linear_return"],
            linear_payload=original["linear_payload"],copy_completion_scripted=False,
            legacy_zero_set_return_versioned=changed,
            original_context_sha256=digest(original["context"]),
            protocol_initialization="once before native INIT; later request-only patches")
    counts=dict(zip(NAMES+SEEK_NAMES,(19,23,25,23)))
    assert number==counts[spec["original_name"]] and current is not None
    assert versioned==int(spec["original_name"]=="regular-alias-reuse")
    yield dict(kind="summary",scenario=spec["name"],model_calls=number,
        final_buffers=current,final_stat_prefix=current[3][:144],
        complete_shared_directory_walk=False,regular_inode_lifecycle=True,
        seek_v1_lifecycle=is_seek,versioned_legacy_seek_returns=versioned,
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
        assert row["kind"]=="isolated" and row["category"] in ("explicit-regular-golden","explicit-seek-golden")
        assert (row.get("seek_v1_case") is True)==(row["category"]=="explicit-seek-golden")
        assert row["before"]==row["input"] and row["patches"]==()
    code,after=result(row["exported"],row["input"],row["linear_return"],row["linear_payload"])
    assert code==row["expected_return"] and after==row["expected_after"]
    if row["kind"]=="isolated":assert str(code)==row["golden_return"]
    assert after[0]==row["input"][0] and after[2]==row["input"][2]
    return code,after

def binding():
    previous=regular.previous
    assert cases.reference is previous and regular.owner is previous.owner is directory.fd is fd
    assert previous.previous is directory.stat_model
    assert seek_cases.reference is regular and seek_cases.previous_cases is cases
    assert regular.oracle.__globals__ is vars(regular)
    assert previous.oracle.__globals__ is vars(previous)
    assert cases.selected_cases.__globals__ is vars(cases)
    assert cases.lifecycle_traces.__globals__ is vars(cases)
    assert seek_cases.selected_cases.__globals__ is vars(seek_cases)
    assert seek_cases.check_case.__globals__ is vars(seek_cases)
    assert seek_cases.lifecycle_traces.__globals__ is vars(seek_cases)
    assert directory.expected.__globals__ is vars(directory)
    return dict(owner_operations=list(regular.EXPORTS),regular_golden_cases=181,
        new_seek_golden_cases=152,regular_continuous_steps=42,new_seek_continuous_steps=48,
        regular_lifecycle_sequences=2,new_seek_lifecycle_sequences=2,
        excluded_previous_unsupported_seek_goldens=8,
        legacy_flow_return_delta=dict(name="regular-alias-reuse-05",old="-95",new="0",all_bytes_unchanged=True),
        inactive_protocol_span=[en.PROTOCOL,en.PROTOCOL+PROTOCOL_BYTES],
        inactive_protocol_sha256=digest(INACTIVE_PROTOCOL),
        active_protocol_erasure_allowed=False,system_bytes=directory.SYSTEM,
        model_preparation_only=True,native_setup_credit=False,
        existing_oracles_or_module_globals_modified=False)
