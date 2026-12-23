#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Versioned dispatcher lifting of the complete B8 ordinary four-buffer matrix.

Published B9 models define two old-golden and three lifted-golden return changes.
The prior B8 adapter and every older oracle stay unmodified. READ below names the
existing dispatcher for the retained consumer API; READ_PROVIDER names the old
standalone export, which is never a subject entry in this host matrix.
"""
from __future__ import annotations
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_regular_read_owner_v1_enumeration_reference as ancestor
import ext2_regular_fd_read_dispatch_v1_reference as dispatch_reference
import ext2_regular_fd_read_dispatch_v1_native_cases as dispatch_cases
previous=ancestor.previous
read_reference,read_cases=ancestor.read_reference,ancestor.read_cases
directory,fd,en=previous.directory,previous.fd,previous.en
regular,cases,seek_cases=previous.regular,previous.cases,previous.seek_cases
REGULAR_OPEN=previous.REGULAR_OPEN
READ=dispatch_reference.DISPATCH
READ_PROVIDER=read_reference.EXPORT
SYSTEM_BYTES=previous.SYSTEM_BYTES
PROTOCOL_BYTES=previous.PROTOCOL_BYTES
INACTIVE_PROTOCOL=previous.INACTIVE_PROTOCOL
fresh=previous.fresh
digest=previous.digest
READ_NAMES=("shared-independent-reuse","mixed-kinds")

def result(entry,inputs,linear_return,linear_payload):
    assert len(inputs)==4 and entry in (*regular.EXPORTS,directory.PROBE,directory.REPLAY)
    return dispatch_reference.graph_expected(entry,*inputs,
        linear_return=linear_return,linear_payload=linear_payload)

def retained_isolated_rows():
    count=0;changed=set()
    for original in previous.isolated_rows():
        previous.validate_row(original)
        row=dispatch_cases._version_return(original)
        row["cohort"]="retained-regular-seek"
        if row["read_dispatch_return_versioned"]:changed.add(row["name"])
        assert dispatch_cases.check_row(row)==(row["expected_return"],row["expected_after"])
        count+=1
        yield row
    assert count==333 and changed==set(dispatch_cases.RETAINED_RETURN_UPDATES)

def read_isolated_rows():
    count=0;changed=set()
    for original in dispatch_cases.routed_read_rows():
        dispatch_cases.check_row(original)
        assert original["exported"]==READ and original["original_export"]==READ_PROVIDER
        inputs=original["input"]
        row=dict(original,category="explicit-read-golden",regular_case=True,
            read_v1_case=True,read_dispatch_v1_case=True,read_subject_call=False,
            original_read_step=True,read_import_expected=fd.get(inputs[1]) in (0,17) if len(inputs[1])>=8 else False,
            original_read_category=original["category"],
            linear_return=0,linear_payload=b"",
            isolated_completion_fields_model_established=False)
        assert result(READ,inputs,0,b"")==dispatch_reference.expected_row(original)
        if row["read_dispatch_return_versioned"]:changed.add(row["name"])
        count+=1;yield row
    assert count==689 and changed==set(dispatch_cases.PROVIDER_NONREAD_UPDATES)

def isolated_rows():
    yield from retained_isolated_rows()
    yield from read_isolated_rows()
    yield from compact_isolated_rows()

def compact_isolated_rows():
    yield from dispatch_cases.compact_directory_error_rows()

def read_scenario_specs():
    return [dict(name="read-lifecycle/"+name,original_name=name,cohort="read-v1")
            for name in READ_NAMES]

def scenario_specs():
    return previous.scenario_specs()+read_scenario_specs()

def apply_read_request(before,patches,entry,*,original_entry):
    """Exact native request writes, classified by the frozen original operation."""
    assert original_entry in (*regular.EXPORTS,READ_PROVIDER) and len(before)==4
    assert entry==(READ if original_entry==READ_PROVIDER else original_entry)
    assert tuple(map(len,before[1:]))==(directory.CONTEXT,directory.SYSTEM,directory.STAT_OUTPUT)
    assert en.protocol(before[1])=="FRESH"
    shape=[(root,offset,len(raw)) for root,offset,raw in patches]
    wanted=[] if entry==regular.INIT else [(1,0,8),(1,24,32 if original_entry==READ_PROVIDER else 24)]
    assert shape==wanted
    context=bytearray(before[1])
    for root,offset,raw in patches:
        assert root==1 and isinstance(raw,bytes)
        context[offset:offset+len(raw)]=raw
    assert len(context)==len(before[1])
    return before[0],bytes(context),before[2],before[3]

def read_trace(spec):
    assert spec in read_scenario_specs()
    matches=[trace for trace in dispatch_cases.read_lifecycle_traces()
             if trace["name"]==spec["original_name"]]
    assert len(matches)==1
    source=matches[0];current=None;image=None;number=0;read_count=0;setup_count=0
    for original in source["rows"]:
        number+=1
        dispatch_cases.check_row(original)
        entry=original["exported"];old_entry=original["original_export"]
        inputs=original["input"];before=original["before"]
        if number==1:
            assert entry==regular.INIT and original["patches"]==()
            patches=();image=inputs[0]
        else:
            assert current is not None and before==current and image==inputs[0]
            assert [(i,at,len(raw)) for i,at,raw in original["patches"]]==[(1,0,8),(1,24,32)]
            request_end=56 if old_entry==READ_PROVIDER else 48
            patches=((1,0,inputs[1][:8]),(1,24,inputs[1][24:request_end]))
            if old_entry!=READ_PROVIDER:
                assert before[1][48:56]==inputs[1][48:56],"Old setup must not need an offset-word write"
        assert apply_read_request(before,patches,entry,original_entry=old_entry)==inputs
        linear_return=original.get("linear_return")
        linear_payload=original.get("linear_payload")
        if linear_return is None:linear_return=0
        if linear_payload is None:linear_payload=b""
        code,after=result(entry,inputs,linear_return,linear_payload)
        assert (code,after)==(original["expected_return"],original["expected_after"])
        current=after
        is_read=old_entry==READ_PROVIDER;read_count+=int(is_read);setup_count+=int(not is_read)
        assert original["read_import_expected"]==is_read
        yield dict(original,scenario=spec["name"],regular_case=True,read_v1_case=True,
            read_dispatch_v1_case=True,read_subject_call=False,original_read_step=is_read,
            patches=patches,linear_return=linear_return,linear_payload=linear_payload,
            original_model_patch_lengths=[len(x[2]) for x in original["patches"]],
            protocol_initialization="once before native INIT; later exact request-only patches")
    assert number==dict(zip(READ_NAMES,(27,21)))[spec["original_name"]]
    assert current is not None and image is not None and current==source["final_buffers"]
    yield dict(kind="summary",scenario=spec["name"],model_calls=number,
        final_buffers=current,final_stat_prefix=current[3][:144],
        complete_shared_directory_walk=False,regular_inode_lifecycle=True,
        read_v1_lifecycle=True,routed_read_v1_lifecycle=True,
        standalone_read_entry_calls=0,original_read_steps_through_dispatch=read_count,
        old_owner_setup_calls=setup_count,
        immutable_image_sha256=digest(image),protocol_remains_fresh=True)

def trace(spec):
    if spec.get("cohort")=="read-v1":yield from read_trace(spec)
    else:
        for row in previous.trace(spec):
            if row["kind"]=="call":
                previous.validate_row(row)
                assert result(row["exported"],row["input"],row["linear_return"],row["linear_payload"])==(
                    row["expected_return"],row["expected_after"])
            yield row

def initial_buffers(spec):
    first=next(trace(spec));assert first["index"]==1
    return first["before"]

def caller_input(before,row):
    if row.get("read_v1_case") is not True:return previous.caller_input(before,row)
    assert row["regular_case"] is True and row["read_dispatch_v1_case"] is True and row["kind"]=="call"
    assert tuple(before)==row["before"] and row["copy_completion_scripted"] is False
    assert row["original_read_step"]==(row["original_export"]==READ_PROVIDER)
    assert row["read_subject_call"] is False
    after=apply_read_request(before,row["patches"],row["exported"],original_entry=row["original_export"])
    assert after==row["input"]
    return after

def validate_row(row):
    assert row["regular_case"] is True
    if row["kind"]=="call":caller_input(row["before"],row)
    else:
        assert row["kind"]=="isolated" and row["before"]==row["input"] and row["patches"]==()
        if row.get("read_v1_case") is True:
            assert row["read_dispatch_v1_case"] is True and row["exported"]==READ
            assert row["original_export"]==READ_PROVIDER and row["read_subject_call"] is False
            assert row["category"]=="explicit-read-golden"
    code,after=result(row["exported"],row["input"],row["linear_return"],row["linear_payload"])
    assert code==row["expected_return"] and after==row["expected_after"]
    if row["kind"]=="isolated":
        assert str(code)==row["golden_return"]
        if row["all_roots_unchanged"]:assert after==row["input"]
    assert after[0]==row["input"][0] and after[2]==row["input"][2]
    return code,after

def binding():
    old=ancestor.binding()
    assert ancestor.previous is previous and ancestor.directory is directory
    assert ancestor.fd is fd and ancestor.en is en and ancestor.regular is regular
    assert ancestor.read_reference is read_reference and ancestor.read_cases is read_cases
    assert dispatch_reference.previous is regular and dispatch_reference.reader is read_reference
    assert dispatch_reference.owner is fd and dispatch_reference.directory is directory
    assert dispatch_cases.reference is dispatch_reference and dispatch_cases.retained is previous
    assert dispatch_cases.read_cases is read_cases and dispatch_cases.owner is fd
    assert dispatch_reference.oracle.__globals__ is vars(dispatch_reference)
    assert dispatch_reference.graph_expected.__globals__ is vars(dispatch_reference)
    for function in (dispatch_cases._version_return,dispatch_cases.routed_read_rows,
                     dispatch_cases.read_lifecycle_traces,dispatch_cases.check_row):
        assert function.__globals__ is vars(dispatch_cases)
    assert previous.result.__globals__ is vars(previous) and ancestor.result.__globals__ is vars(ancestor)
    dispatch_reference.binding()
    original=(ROOT/dispatch_cases.ORIGIN_PATH).read_bytes()
    assert len(original)==dispatch_cases.ORIGIN_BYTES==9687
    assert digest(original)==dispatch_cases.ORIGIN_SHA256=="83f65f75206c3d6f9466c48b410ce011c690e7af084a18eb840edb95655987ff"
    assert dispatch_cases.ORIGIN_GIT_BLOB=="fc2e071a4572884a32de241da3b3c241826676c3"
    assert dispatch_cases.EXCLUDED_PRODUCER_ENTRIES==("retained_rows","rows","ancestor_rows")
    assert "test_ext2_dir_fd_stat_owner_stack_v1_enumeration" not in sys.modules
    assert "ext2_regular_fd_read_dispatch_v1_cases" not in sys.modules
    compact=(ROOT/dispatch_cases.COMPACT_SOURCE_TEST).read_bytes()
    assert len(compact)==dispatch_cases.COMPACT_SOURCE_TEST_BYTES==21531
    assert digest(compact)==dispatch_cases.COMPACT_SOURCE_TEST_SHA256
    assert dispatch_cases.compact_directory_error_rows.__globals__ is vars(dispatch_cases)
    assert dispatch_cases.COMPACT_DIRECTORY_ERRNOS=={1:9,18:9,19:21,20:9,77:22}
    manifest=dispatch_cases.replacement_manifest()
    assert len(manifest)==7
    return dict(parent_standalone_read_adapter=old,dispatcher_operation=READ,
        standalone_read_provider=READ_PROVIDER,standalone_read_subject_entry_calls=0,
        prior_matrix_calls=932,versioned_prior_matrix_returns=2,
        lifted_read_golden_cases=689,versioned_known_nonread_golden_returns=3,
        read_continuous_steps=48,original_read_steps_through_dispatch=23,
        old_owner_setup_calls_in_read_flows=25,read_lifecycle_sequences=2,
        replacements=manifest,supplemental_215_native_calls=0,
        pure_case_source_origin=dispatch_cases.ORIGIN_PATH,
        pure_case_source_sha256=dispatch_cases.ORIGIN_SHA256,
        pure_case_function_locators=[list(row) for row in dispatch_cases.PURE_FUNCTION_LOCATORS],
        excluded_producer_entry_points=list(dispatch_cases.EXCLUDED_PRODUCER_ENTRIES),
        standalone_ancestor_observer_imported=False,
        supplemental_scope="producer source-model suite only; excluded from this 1669-call matrix",
        request_patch_contract="INIT none; original read/pread 0:8+24:56; old setup 0:8+24:48",
        compact_error_isolated_rows=135,compact_error_native_setup_credit=False,
        compact_error_read_provider_calls=0,compact_error_source_test=dispatch_cases.COMPACT_SOURCE_TEST,
        compact_error_source_test_sha256=dispatch_cases.COMPACT_SOURCE_TEST_SHA256,
        read_view_indices=[0,1,3],immutable_image_required_for_typed_lifetime=True,
        system_unchanged=True,model_preparation_only=True,native_setup_credit=False,
        existing_oracles_or_module_globals_modified=False)
