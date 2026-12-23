#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Named, versioned FD-route goldens and complete retained four-buffer flows.

The prior 932-case matrix has exactly two named return updates. The 689
standalone read cases and 48 lifecycle steps enter the existing dispatch export;
three known non-read controls explicitly change their errors on this surface.
A separate 215-row ancestor check records two negative-pread kind errors.
There is no active-protocol reset or old-model/global monkeypatch.
"""
from __future__ import annotations
import hashlib,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_regular_fd_read_dispatch_v1_reference as reference
import ext2_regular_fd_seek_owner_v1_enumeration_reference as retained
import ext2_regular_read_owner_v1_cases as read_cases
import test_ext2_dir_fd_stat_owner_stack_v1_enumeration as original_directory
owner=reference.owner
MASK,CONTEXT,OUTPUT=reference.MASK,reference.CONTEXT,reference.OUTPUT
SYSTEM=retained.SYSTEM_BYTES
RETAINED_RETURN_UPDATES={
    "kind3-unsupported-io-0":(-95,-22,"read full-width count exceeds 4096"),
    "kind3-unsupported-io-17":(-95,-22,"pread offset is signed-negative before FD"),
}
ANCESTOR_RETURN_UPDATES={
    "route-directory-17":(-21,-22,"negative pread offset precedes directory kind"),
    "route-regular-17":(-95,-22,"negative pread offset precedes memory kind"),
}
PROVIDER_NONREAD_UPDATES={
    "unknown-nr-1":(-38,-9,"retained write resolves deliberately invalid FD"),
    "unknown-nr-18":(-38,-9,"retained pwrite resolves deliberately invalid FD"),
    "unknown-nr-8":(-38,-9,"retained lseek resolves deliberately invalid FD"),
}

def replacement_manifest():
    return [dict(cohort=group,name=name,old_return=str(old),new_return=str(new),
                 reason=reason,complete_buffers_unchanged=True)
        for group,rows in (("retained-932",RETAINED_RETURN_UPDATES),
                           ("supplemental-owner-215",ANCESTOR_RETURN_UPDATES),
                           ("standalone-read-689-lift",PROVIDER_NONREAD_UPDATES))
        for name,(old,new,reason) in sorted(rows.items())]

def _version_return(row):
    name=row["name"]
    if name not in RETAINED_RETURN_UPDATES:return dict(row,read_dispatch_return_versioned=False)
    old,new,reason=RETAINED_RETURN_UPDATES[name]
    assert row["expected_return"]==old&MASK and row["expected_after"]==row["input"]
    raw=row["input"][1]
    assert row["exported"]==reference.DISPATCH and len(raw)==CONTEXT
    assert reference.bound(raw) and owner.get(raw) in (0,17)
    assert owner.get(raw,40)==MASK and owner.get(raw,24)==0
    if owner.get(raw)==17:assert owner.get(raw,48)>reference.reader.MAX_POSITION
    return dict(row,expected_return=new&MASK,golden_return=str(new&MASK),
        previous_expected_return=str(old&MASK),read_dispatch_return_versioned=True,
        read_dispatch_version_reason=reason,category="versioned-read-dispatch-refusal")

def retained_rows():
    """Original 509 directory calls + 333 typed goldens + 90 lifecycle steps."""
    count=0
    for row in original_directory.isolated_rows():
        original_directory.wanted_row(row);count+=1
        yield dict(row,cohort="retained-directory",read_dispatch_return_versioned=False)
    fixtures,_=original_directory.legacy.linear.image_reference()
    assert len(fixtures)==6
    for spec in original_directory.scenarios(fixtures):
        for row in original_directory.cases.trace(spec):
            if row["kind"]=="summary":continue
            original_directory.wanted_row(row);count+=1
            yield dict(row,cohort="retained-directory",read_dispatch_return_versioned=False)
    assert count==509
    versioned=set()
    for row in retained.isolated_rows():
        retained.validate_row(row);changed=_version_return(row)
        if changed["read_dispatch_return_versioned"]:versioned.add(row["name"])
        count+=1;yield dict(changed,cohort="retained-regular-seek")
    assert versioned==set(RETAINED_RETURN_UPDATES)
    for spec in retained.scenario_specs():
        for row in retained.trace(spec):
            if row["kind"]=="summary":continue
            retained.validate_row(row);count+=1
            yield dict(row,cohort="retained-regular-seek",read_dispatch_return_versioned=False)
    assert count==932

def routed_read_rows():
    """Exact standalone buffers/goldens, with three explicit non-read errors."""
    count=0;versioned=set()
    for original in read_cases.selected_cases():
        wanted=read_cases.check_case(original)
        before=(original["image"],retained.fresh(original["context"]),SYSTEM,original["output"])
        after=(before[0],retained.fresh(wanted[1]),before[2],wanted[2])
        code=wanted[0];name=original["name"];changed=name in PROVIDER_NONREAD_UPDATES
        if changed:
            old,new,reason=PROVIDER_NONREAD_UPDATES[name]
            assert code==old&MASK and after==before
            assert owner.get(before[1]) in (1,18,8) and owner.get(before[1],24)==MASK
            code=new&MASK;versioned.add(name)
        else:reason=None
        count+=1
        yield dict(kind="isolated",scenario="routed-read/"+name,index=1,name=name,
            exported=reference.DISPATCH,cohort="routed-read",category=original["category"],
            input=before,before=before,patches=(),expected_return=code,expected_after=after,
            linear_return=None,linear_payload=None,copy_completion_scripted=False,
            golden_return=str(code),all_roots_unchanged=after==before,
            read_dispatch_return_versioned=changed,read_dispatch_version_reason=reason,
            original_export=original["exported"],
            original_context_sha256=hashlib.sha256(original["context"]).hexdigest(),
            protocol_initialization="inactive gap seeded FRESH before allocation only")
    assert count==689 and versioned==set(PROVIDER_NONREAD_UPDATES)

def read_lifecycle_traces():
    """Both inherited flows now use DISPATCH; all 48 complete buffers retained."""
    for original_trace in read_cases.lifecycle_traces():
        previous=None;rows=[]
        for index,original in enumerate(original_trace["steps"],1):
            inputs=(original["image"],retained.fresh(original["context"]),SYSTEM,original["output"])
            after=(inputs[0],retained.fresh(original["expected_context"]),inputs[2],original["expected_output"])
            exported=reference.DISPATCH if original["exported"]==reference.reader.EXPORT else original["exported"]
            if previous is None:
                assert exported==reference.INIT;before=inputs;patches=()
            else:
                before=previous
                patches=((1,0,inputs[1][:8]),(1,24,inputs[1][24:56]))
                assert apply_read_patches(before,patches)==inputs
            rows.append(dict(kind="call",scenario="routed-read-lifecycle/"+original_trace["name"],
                index=index,name=original["name"],exported=exported,
                cohort="routed-read-lifecycle",category=original["category"],
                before=before,input=inputs,patches=patches,
                expected_return=original["expected_result"],expected_after=after,
                linear_return=original.get("linear_return"),linear_payload=original.get("linear_payload"),
                copy_completion_scripted=False,read_dispatch_return_versioned=False,
                original_export=original["exported"],
                read_import_expected=original["exported"]==reference.reader.EXPORT))
            previous=after
        assert previous[1]==retained.fresh(original_trace["final_context"])
        assert previous[3]==original_trace["final_output"]
        yield dict(name=original_trace["name"],rows=rows,final_buffers=previous,
            ordinary_model_only=True,actual_native_setup_calls=0)

def apply_read_patches(before,patches):
    roots=list(before)
    for index,offset,data in patches:
        assert index==1 and (offset,len(data)) in ((0,8),(24,32))
        raw=bytearray(roots[index]);raw[offset:offset+len(data)]=data;roots[index]=bytes(raw)
    return tuple(roots)

def rows():
    yield from retained_rows()
    yield from routed_read_rows()
    for trace in read_lifecycle_traces():yield from trace["rows"]

def assert_row(row,actual):
    wanted=(row["expected_return"],row["expected_after"])
    assert actual==wanted,(row["scenario"],row["name"],actual[0],wanted[0])
    code,after=actual
    assert after[0]==row["input"][0]
    if row["exported"] in reference.EXPORTS:assert after[2]==row["input"][2]
    else:assert after[3]==row["input"][3]
    if row["cohort"]=="routed-read-lifecycle":
        assert apply_read_patches(row["before"],row["patches"])==row["input"]
    return actual

def check_row(row):return assert_row(row,reference.expected_row(row))

def ancestor_rows():
    """Keep all 215 original inputs; exactly two new negative-pread results."""
    seen=set();count=0
    for original in owner.selected_cases():
        old=reference.previous.expected(original);wanted=old
        if original["name"] in ANCESTOR_RETURN_UPDATES:
            a,b,reason=ANCESTOR_RETURN_UPDATES[original["name"]]
            assert old[0]==a&MASK and old[1:]==(original["context"],original["output"])
            assert owner.get(original["context"])==17
            assert owner.get(original["context"],48)>reference.reader.MAX_POSITION
            wanted=(b&MASK,old[1],old[2]);seen.add(original["name"])
        yield original,wanted,old
        count+=1
    assert count==215 and seen==set(ANCESTOR_RETURN_UPDATES)
