#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure native-case source derived from the pinned published B9 producer.

Seven complete function bodies and all three named-return maps are retained.
The additional compact-error generator cross-checks its explicit errno table
against the unchanged predecessor model before the four-buffer lifting.
The B5 host-runner import and producer-only retained_rows/rows/ancestor_rows are
excluded. The new host owns the retained 932 path. No old observer or module is
modified, disabled, imported, or rebound by this source. The supplemental 215
matrix remains producer-only evidence and is not executed by this host.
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


ORIGIN_PATH="tests/ext2_regular_fd_read_dispatch_v1_cases.py"
ORIGIN_BYTES=9687
ORIGIN_SHA256="83f65f75206c3d6f9466c48b410ce011c690e7af084a18eb840edb95655987ff"
ORIGIN_GIT_BLOB="fc2e071a4572884a32de241da3b3c241826676c3"
EXCLUDED_PRODUCER_ENTRIES=("retained_rows","rows","ancestor_rows")
PURE_FUNCTION_LOCATORS=(
    ("replacement_manifest",38,44),
    ("_version_return",46,58),
    ("routed_read_rows",87,111),
    ("read_lifecycle_traces",113,140),
    ("apply_read_patches",142,147),
    ("assert_row",154,163),
    ("check_row",165,165),
)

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


COMPACT_SOURCE_TEST="tests/test_author_ext2_regular_fd_read_dispatch_v1.py"
COMPACT_SOURCE_TEST_BYTES=21531
COMPACT_SOURCE_TEST_SHA256="6bc89a5c0612dc88d3d978cc569d0325e32fdcf56e218887deeee124eebadc8c"
COMPACT_SOURCE_METHOD=("ReadDispatchSourceTests.test_compact_directory_errors_preserve_reachable_contract",210,245)
COMPACT_DIRECTORY_ERRNOS={1:9,18:9,19:21,20:9,77:22}

def compact_directory_error_rows():
    """135 model-established inactive inputs; every complete root is unchanged."""
    fix=read_cases.fixture(1024)
    directory,_=owner.directory_context(fix["image"],fix["records"][0]["directory"],inode=2)
    memory=owner.initialized(owner.canonical((dict(fd=0),)))
    bases={1:memory,2:directory,3:fix["context"]}
    numbers=(1,18,19,20,77);checked=0
    for kind,base in bases.items():
        for descriptor in (0,7,MASK):
            for high in (0,1<<32,1<<63):
                for number in numbers:
                    raw=reference.request(base,nr=high|number,fd=descriptor,count=31,offset=7,argument=9)
                    error=38 if high else (9 if descriptor else (COMPACT_DIRECTORY_ERRNOS[number] if kind==2 else 95))
                    wanted=(-error&MASK,raw,read_cases.POISON)
                    assert reference.previous.oracle(reference.DISPATCH,fix["image"],raw,read_cases.POISON)==wanted
                    inputs=(fix["image"],retained.fresh(raw),SYSTEM,read_cases.POISON)
                    name="kind-%d-fd-%d-high-%d-nr-%d"%(kind,descriptor,high,number)
                    row=dict(kind="isolated",scenario="compact-directory-errors/"+name,index=1,name=name,
                        exported=reference.DISPATCH,cohort="compact-directory-errors",
                        category="compact-directory-error-contract",regular_case=True,compact_error_case=True,
                        before=inputs,input=inputs,patches=(),expected_return=wanted[0],expected_after=inputs,
                        linear_return=0,linear_payload=b"",copy_completion_scripted=False,
                        golden_return=str(wanted[0]),all_roots_unchanged=True,
                        isolated_completion_fields_model_established=False,
                        compact_kind=kind,compact_descriptor=descriptor,compact_high=high,compact_number=number,
                        independent_errno=error,read_import_expected=False,read_subject_call=False,
                        old_model_cross_check=True,actual_native_setup_credit=False,
                        protocol_initialization="inactive gap seeded FRESH before isolated allocation only",
                        original_context_sha256=hashlib.sha256(raw).hexdigest())
                    assert reference.expected_row(row)==(wanted[0],inputs)
                    checked+=1;yield row
    assert checked==135
