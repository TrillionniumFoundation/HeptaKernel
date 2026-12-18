#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validation-only ordinary dispatch witness host and saved replay.

Only complete, exact, disjoint owned roots are used: capsule256, public800,
and private work2328. The owner role means the entire public800 record.
Expectations are complete original PASS witness297 byte-model records.
No oracle/author/self-test/compiler is called by this host. Stage112 is
compared to the fixed record; all2216 trailing private bytes must be unchanged.
Saved mode does not load the subject library or call any export.
"""
from __future__ import annotations
import argparse
import ast
import collections
import ctypes as C  # Standard-library PyDLL(None) bootstrap precedes the hook.
import hashlib
import itertools
import json
import os
from pathlib import Path
import struct
import sys
import traceback
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Dispatch-witness host requires assertions")
HERE=Path(__file__).resolve().parent
ROOT=Path("/workspace/scratch/284970d60e09/local-dispatch-witness-build298-preparation/source-root")
FROZEN=HERE/"host-freeze.json"
# Actual298 report and library identities must be bound after the separate build.
# A pending/missing freeze cannot borrow an older component's qualification.
NATIVE_REPORT=None
NATIVE_ROOT=None
MASK=(1<<64)-1
ENTRY_EXPORTS=dict(observe="native_task_accounting_dispatch_witness_observe")
INPUT_ROLE=dict(observe="capsule")
ROLE_BYTES=dict(capsule=256,owner=800,work=2328)
ROOT_ROLES=tuple(ROLE_BYTES)
STATUS_DISPOSITIONS={0:"success",18446744073709551594:"invalid",
    18446744073709551605:"stale",18446744073709551501:"incomplete"}
EXPECTED_STATUS_COUNTS={0: 58, 18446744073709551501: 23, 18446744073709551594: 79, 18446744073709551605: 25}
MODEL_ARCHIVE=HERE.parent/"source-preparation/retained-witness-report.tar.xz"
MODEL_PLAN=HERE.parent/"source-preparation/ordinary-cases-plan.json"
MODEL_MEMBER="pure-byte-model-report.json"
MODEL_ARCHIVE_BYTES=11752
MODEL_PLAN_BYTES=47189
MODEL_RAW_BYTES=4074431
MODEL_ARCHIVE_SHA256="5aff3bd534efc4fc1b5e446fd794a8b7f179fce48d1da8b270803d679abaf83c"
MODEL_PLAN_SHA256="747fabf4d18cf99a65f883e6a7d110f1142349962822881067792d1a254a850b"
MODEL_RAW_SHA256="e896ec4e69fcb2ce9da10aa8f8438c145c54d4e0455ef93e4231cd025b00dccb"
GUARD=64
SCHEMA="heptakernel.local-dispatch-witness-host299.v1"
PLAN_SCHEMA="heptakernel.dispatch-witness-cold-record-campaign299.v1"
COUNTER_SCHEMA="heptakernel.dispatch-witness-fact-prefix299.v1"
DISPOSITIONS=tuple(STATUS_DISPOSITIONS.values())
SCRIPT_ORIGINAL=Path(__file__).read_bytes()
SCRIPT_AST=hashlib.sha256(ast.dump(ast.parse(SCRIPT_ORIGINAL),include_attributes=False).encode()).hexdigest()
AUDIT={"mode":None,"subject_library_loads":0,"readonly_decoder_processes":0,"rejected_events":[]}
native=None
freeze=None
freeze_bytes=None


def sha(raw):return hashlib.sha256(raw).hexdigest()


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def write_json(path,value):
    path=Path(path);raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    temporary=path.with_name(path.name+".writing")
    with temporary.open("wb")as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes()==raw


def json_line(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()


def append_line(path,value):
    raw=json_line(value)
    with Path(path).open("ab")as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return sha(raw)


def read_lines(path):
    raw=Path(path).read_bytes()
    assert not raw or raw.endswith(b"\n"),"Incomplete original JSONL record"
    rows=[]
    for line in raw.splitlines(keepends=True):
        value=json.loads(line)
        assert line==json_line(value),"Noncanonical or changed original record"
        rows.append((value,sha(line)))
    return rows


def reject_event(event,args):
    """Validation guard: no new compilation; saved cannot dlopen any library."""
    if event=="ctypes.dlopen":
        permitted=(AUDIT["mode"]=="host" and AUDIT["subject_library_loads"]==0
            and args and args[0]==freeze["shared_library"]["path"])
        if permitted:
            assert identity(args[0])==freeze["shared_library"]
            AUDIT["subject_library_loads"]+=1
            return
    elif event=="subprocess.Popen":
        executable,argv,_,_=args
        expected=freeze["objdump"]
        permitted=(AUDIT["mode"]in ("host","saved") and type(argv)in (list,tuple)
            and len(argv)==13 and str(executable)==expected["path"]
            and list(argv[:12])==[expected["path"],"-D","-z","-w","-b","binary",
                "-m","i386:x86-64","-M","intel","--insn-width=16","--adjust-vma=4096"])
        if permitted:
            path=Path(argv[-1])
            assert path.is_absolute() and path.name=="text.bin"
            assert path.parent.name.startswith("hepta-boot-stack-")
            assert sha(path.read_bytes())==freeze["native_text_sha256"]
            assert identity(expected["path"])==expected
            AUDIT["readonly_decoder_processes"]+=1
            return
    elif not (event in ("os.system","os.fork","os.forkpty","os.posix_spawn","os.posix_spawnp")
              or event.startswith("os.exec")or event.startswith("os.spawn")):
        return
    AUDIT["rejected_events"].append(dict(event=event,args=repr(args)))
    raise RuntimeError("Execution outside this fixed validation mode: "+event)


def bootstrap(mode):
    global native,freeze,freeze_bytes,NATIVE_REPORT,NATIVE_ROOT
    assert mode in ("inventory","host","saved")
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2]==(3,12)
    freeze_bytes=FROZEN.read_bytes();freeze=json.loads(freeze_bytes)
    assert freeze["schema"]=="heptakernel.dispatch-witness-host299-native-binding.v1"
    assert freeze["native_binding_status"]=="ACTUAL_VERIFIED_NATIVE_REPORT"
    assert freeze["native_build_schema"]=="heptakernel.validation-dispatch-witness298-native.v1"
    assert freeze["host"]==identity(__file__)
    assert freeze["host_ast_sha256"]==SCRIPT_AST
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert freeze["retained_model_archive"]==identity(MODEL_ARCHIVE)
    assert freeze["ordinary_cases_plan"]==identity(MODEL_PLAN)
    NATIVE_REPORT=Path(freeze["native_report"]["path"]).resolve(strict=True)
    NATIVE_ROOT=NATIVE_REPORT.parent
    assert identity(NATIVE_REPORT)==freeze["native_report"]
    report=json.loads(NATIVE_REPORT.read_bytes())
    assert report["schema"]==freeze["native_build_schema"] and report["status"]=="COMPILED"
    assert (report["object_count"],report["record_count"],report["export_count"],
        report["external_relocations"],report["metadata_bytes"])==(6,22,14,13,7232)
    model_source_files()
    for row in freeze["critical_before_import"]:
        assert identity(row["path"])==row
    assert identity(sys.executable)==freeze["python"]
    AUDIT["mode"]=mode
    sys.addaudithook(reject_event)
    sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
    import validate_dispatch_witness_build298 as build_module
    native=build_module
    assert Path(native.__file__).resolve()==ROOT/"tests/validate_dispatch_witness_build298.py"
    assert native.ROOT==ROOT and native.SCHEMA==freeze["native_build_schema"]
    assert native.ROLES==("witness","receipt","caller","coordinator","leaf","group")
    assert native.EXPORTS==tuple(ENTRY_EXPORTS.values())+(
        "native_task_accounting_dispatch_receipt_init","native_task_accounting_dispatch_receipt_capture",
        "native_task_accounting_dispatch_receipt_observe","native_task_accounting_dispatch_receipt_account",
        "native_task_accounting_supplied_interval_init","native_task_accounting_supplied_interval_advance",
        "native_task_accounting_owned_group_init","native_task_accounting_owned_group_apply",
        "native_task_accounting_owned_group_collect","native_task_accounting_leaf_init",
        "native_task_accounting_leaf_apply","native_task_accounting_leaf_snapshot",
        "native_task_group_accounting_snapshot")
    assert native.ORACLES==("tests/task_accounting_dispatch_witness_oracle.py",
        "tests/task_accounting_dispatch_receipt_oracle.py","tests/task_accounting_supplied_interval_oracle.py",
        "tests/task_accounting_owned_group_oracle.py","tests/task_accounting_leaf_oracle.py",
        "tests/task_group_accounting_oracle.py")
    assert not AUDIT["rejected_events"]


def guard(root_id,side):
    return bytes.fromhex(sha(("group-adjusted-rusage220:"+root_id+":"+side).encode()))*2


def envelope(root_id,payload):
    return guard(root_id,"before")+payload+guard(root_id,"after")


def scope():
    return dict(validation_tool_not_production_host=True,actual_kernel_task_accounting_sampled=False,
        actual_group_membership_sampled=False,actual_lifecycle_or_reap_ownership_qualified=False,
        actual_clock_capture_or_issuance_qualified=False,actual_EOI_execution_or_qualification_claimed=False,
        actual_EOI_calls=0,actual_scheduler_events_qualified=False,actual_dispatcher_calls=0,
        direct_provider_entry_calls=0,indirect_provider_entry_calls=None,
        indirect_provider_call_counts_measured=False,provider_control_objects_used=False,
        user_memory_access=False,protected_pointers_tested=False,fault_behavior_qualified=False,
        syscall_complete=False,full_linux_acceptance="HOLD",additional_object_compiles=0,
        additional_prelink_gate_calls=0,concurrent_access_qualified=False,
        intermediate_store_order_observed=False,complete_owned_exact_shape_roots_only=True,
        shape_only_cases_excluded=6,synthetic_provider_reply_cases_excluded=2,
        numeric_seeded_states_are_real_lifecycle_histories=False,
        owner_refresh_permitted=False,work_refresh_permitted=False,input_refresh_permitted=False,
        private2328_comparison="FIXED_SOURCE_BASELINE_OBSERVATION_NOT_PUBLIC_ABI",
        work_public_bytes=0,private_stage_range=[0,112],private_provider_tail_range=[112,2328],
        private_stage_may_change=True,all2216_tail_bytes_preservation_required=True,
        local_refusal_preserves_all2328_work_bytes=True,
        normal_nonzero_preserves_entire_public800=True,
        owner_role_means_entire_public800=True,embedded_provider_owner_range=[320,800],
        every_capsule_is_supplied_numeric_data=True,
        frozen_completed_model_records_reused_without_oracle_execution=True,
        abstract_fixture_private_bytes_used_as_native_expectations=False,new_model_runs=0)


def model_source_files(output=None):
    """Fresh complete witness-report archive/selection bytes and saved copies."""
    rows={}
    for name,path,size,digest in (
        ("retained-model.tar.xz",MODEL_ARCHIVE,MODEL_ARCHIVE_BYTES,MODEL_ARCHIVE_SHA256),
        ("ordinary-cases-plan.json",MODEL_PLAN,MODEL_PLAN_BYTES,MODEL_PLAN_SHA256),
    ):
        assert path.is_file()and not path.is_symlink()
        raw=path.read_bytes();assert len(raw)==size and sha(raw)==digest
        if output is not None:
            saved=Path(output)/"tool"/name
            assert saved.is_file()and not saved.is_symlink()
            assert saved.read_bytes()==raw
        rows[name]=identity(path)
    return dict(files=rows,current_and_saved_bytes_equal=output is not None,
        retained_raw_model_sha256=MODEL_RAW_SHA256,new_oracle_calls=0)


def frozen_records():
    """Read complete immutable PASS records; never import or call a model."""
    model_source_files()
    selected=json.loads(MODEL_PLAN.read_bytes())
    assert selected["schema"]=="heptakernel.witness297.native299-ordinary-data-plan.v1"
    assert selected["status"]=="PASSIVE_FROZEN_MODEL_SELECTION_NATIVE_HOST_NOT_STARTED"
    assert selected["model"]["sha256"]==MODEL_RAW_SHA256 and selected["model_member"]==MODEL_MEMBER
    assert selected["archive"]==dict(identity(MODEL_ARCHIVE),
        git_blob=hashlib.sha1(b"blob "+str(MODEL_ARCHIVE.stat().st_size).encode()+b"\0"+MODEL_ARCHIVE.read_bytes()).hexdigest())
    assert all(type(value)is int and value==0 for value in selected["executed_by_this_selection"].values())
    with tarfile.open(MODEL_ARCHIVE,"r:xz")as archive:
        members=archive.getmembers()
        assert len(members)==1 and members[0].name==MODEL_MEMBER
        member=members[0]
        assert member.isfile()and not member.issym()and not member.islnk()and member.size==MODEL_RAW_BYTES
        stream=archive.extractfile(member);assert stream is not None
        with stream:raw=stream.read()
    assert len(raw)==MODEL_RAW_BYTES and sha(raw)==MODEL_RAW_SHA256
    model=json.loads(raw);records=model["records"]
    assert model["schema"]=="heptakernel.witness297.pure-byte-model-report.v1"
    assert model["status"]=="PURE_BYTE_MODEL_PASS"
    assert len(records)==selected["model_record_count"]
    assert [row["index"]for row in records]==list(range(len(records)))
    assert len({row["name"]for row in records})==len(records)
    assert model["counters"]==selected["original_model_counters"]
    assert all(model["counters"][key]==len(records)for key in ("attempts","returns","raw_records","verified"))
    assert model["counters"]["journal_records"]==4*len(records)
    assert model["counters"]["entry_source_checks"]==2*len(records)
    assert model["pending"]is None and model["error"]is None
    assert model["audit_rejected_events"]==model["finalization_errors"]==[]
    assert model["expected_case_bytes_frozen_before_first_transition"]is True
    assert model["histories_continue_actual_public_and_work_without_refresh"]is True
    assert model["synthetic_provider_cases_separate"]is model["shape_cases_only_ordinary_bytes"]is True
    assert model["old_model_selftests_were_not_rerun"]is True
    assert model["before_and_after_source_identities_equal"]is True
    assert model["source_before"]==model["source_after"]==selected["original_model_source_identities"]
    model_scope=model["scope"]
    assert model_scope["kind"]=="NEW_PURE_BYTE_MODEL_CAMPAIGN"
    assert model_scope["all_capsules_supplied_numeric_data"]is model_scope["wrong_shapes_are_bytes_only"]is True
    assert model_scope["true_producer"]is model_scope["old_composed_report_rerun"]is False
    assert model_scope["full_linux_acceptance"]=="HOLD"
    for key in ("actual_dispatcher_calls","actual_EOI_calls","actual_clock_calls","HIA_interpretations",
                "HIA_compiler_calls","decoder_calls","DSO_loads","native_calls","guest_calls","CI_calls",
                "old_selftests","old_capture_or_account_calls"):
        assert model_scope[key]==0,key
    for label,name in (
        ("oracle.py","tests/task_accounting_dispatch_witness_oracle.py"),
        ("provider294.py","tests/task_accounting_dispatch_receipt_oracle.py"),
        ("contract.md","docs/native-task-accounting-dispatch-witness-contract-v1.md"),
    ):
        current=(ROOT/name).read_bytes();row=model["source_before"][label]
        assert len(current)==row["bytes"]and sha(current)==row["sha256"]
        assert hashlib.sha1(b"blob "+str(len(current)).encode()+b"\0"+current).hexdigest()==row["git_blob"]
    shape=[row["index"]for row in records if row["shape_only"]]
    synthetic=[row["index"]for row in records if row["synthetic_provider_status"]is not None]
    assert len(shape)==6 and len(synthetic)==2 and not set(shape)&set(synthetic)
    assert shape==selected["excluded_shape_indices"]
    assert synthetic==selected["excluded_synthetic_reply_indices"]
    assert all(records[i]["category"]=="SHAPE_MODEL_ONLY"and records[i]["history"]is None for i in shape)
    assert all(records[i]["category"]=="SYNTHETIC_PROVIDER_REPLY_ONLY"and records[i]["history"]is None for i in synthetic)
    indices=[i for i in range(len(records))if i not in set(shape+synthetic)]
    assert indices==selected["selected_indices"]
    pins=selected["selected_record_identities"]
    assert [row["index"]for row in pins]==indices
    for pinned,index in zip(pins,indices,strict=True):
        record=records[index]
        original=json.dumps(record,sort_keys=True,separators=(",",":")).encode()
        assert len(original)==pinned["canonical_bytes"]and sha(original)==pinned["sha256"]
        assert record["name"]==pinned["name"]
        assert record["verified"]is record["reference_return_observed"]is True
        assert record["shape_only"]is False and record["synthetic_provider_status"]is None
        assert record["category"]not in ("SHAPE_MODEL_ONLY","SYNTHETIC_PROVIDER_REPLY_ONLY")
        assert type(record["actual_status"])is int and 0<=record["actual_status"]<=MASK
        assert record["actual_status"]==record["expected_status"]and record["actual_status"]in STATUS_DISPOSITIONS
        assert record["public_after_hex"]==record["expected_public_hex"]
        assert record["work_after_hex"]==record["expected_work_hex"]
        assert record["capsule_after_hex"]==record["capsule_hex"]
        assert record["actual_accounting_commit"]is False
        assert record["fixture_attempts"]==record["fixture_returns"]==0
        count=record["real_observe_returns"]
        assert type(count)is int and count in (0,1)
        assert record["real_observe_attempts"]==count==record["returned_provider_calls"]==record["expected_provider_calls"]
        capsule=bytes.fromhex(record["capsule_hex"])
        public_before=bytes.fromhex(record["public_before_hex"]);public_after=bytes.fromhex(record["public_after_hex"])
        work_before=bytes.fromhex(record["work_before_hex"]);work_after=bytes.fromhex(record["work_after_hex"])
        assert len(capsule)==256 and len(public_before)==len(public_after)==800
        assert len(work_before)==len(work_after)==2328
        assert work_after[112:]==work_before[112:]
        assert public_after[160:]==public_before[160:]
        if record["actual_status"]:assert public_after==public_before
        if count:
            observation=bytes.fromhex(record["observation_hex"])
            assert len(observation)==112 and work_after[:112]==observation
        else:
            assert record["actual_status"]!=0 and record["observation_hex"]is None
            assert work_after==work_before
        assert record["public_changed"]is (public_after!=public_before)
        assert record["work_changed"]is (work_after!=work_before)
    assert selected["planned_operations"]==dict(observe=len(indices))
    assert selected["planned_unsigned_status_counts"]=={str(k):v for k,v in EXPECTED_STATUS_COUNTS.items()}
    histories={}
    for i in indices:
        row=records[i]
        if row["history"]is not None:histories.setdefault(row["history"],[]).append(i)
    assert len(histories)==6 and histories==selected["planned_histories"]
    assert set(histories)==set(model["histories"])
    for name,chosen in histories.items():
        row=model["histories"][name];last=records[chosen[-1]]
        assert row["indices"]==chosen
        assert row["public_hex"]==last["public_after_hex"]and row["work_hex"]==last["work_after_hex"]
    return selected,records


def campaign():
    """Construct ordinary roots from completed original bytes; execute no oracle."""
    selection,records=frozen_records()
    roots={};state={};calls=[];uses=collections.Counter();pairs={};history_map={}
    history_metadata={}
    for name,indices in selection["planned_histories"].items():
        assert name not in history_metadata and all(i in selection["selected_indices"]for i in indices)
        assert not any(i in history_map for i in indices)
        history_map.update({i:name for i in indices})
        history_metadata[name]=dict(first_model_index=indices[0],entries=len(indices),
            model_indices=indices,original_model_history_name=name,
            native_EOI_execution=False,synthetic_return_controls_used=False)
    def root(role,label,payload):
        assert role in ROOT_ROLES and type(payload)is bytes and len(payload)==ROLE_BYTES[role]
        name=f"r{len(roots):04d}"
        roots[name]=dict(id=name,role=role,label=label,bytes=len(payload),initial_hex=payload.hex())
        state[name]=payload
        return name
    for model_index in selection["selected_indices"]:
        record=records[model_index]
        assert type(record)is dict and record["index"]==model_index
        assert record["reference_return_observed"]is record["verified"]is True
        assert record["synthetic_provider_status"]is None and record["shape_only"]is False
        operation="observe"
        input_raw=bytes.fromhex(record["capsule_hex"])
        owner_before=bytes.fromhex(record["public_before_hex"])
        owner_after=bytes.fromhex(record["public_after_hex"])
        work_before=bytes.fromhex(record["work_before_hex"])
        work_after=bytes.fromhex(record["work_after_hex"])
        assert len(input_raw)==256 and len(owner_before)==len(owner_after)==800
        assert len(work_before)==len(work_after)==2328
        code=record["actual_status"]
        assert type(code)is int and 0<=code<=MASK and code in STATUS_DISPOSITIONS
        assert code==record["expected_status"]
        history=history_map.get(model_index)
        assert record["history"]==history
        unit="history:"+history if history is not None else"case:"+str(model_index)
        if history is None:assert unit not in pairs
        is_seed=unit not in pairs
        assert is_seed==(model_index in selection["planned_numeric_seed_indices"])
        if is_seed:
            pairs[unit]=[root("owner",unit+":public800",owner_before),root("work",unit+":private2328",work_before)]
        owner_name,work_name=pairs[unit]
        # A reused pair starts from its previous actual expected output; there is
        # no refreshed fixture state, including either private region.
        assert state[owner_name]==owner_before and state[work_name]==work_before
        label=record["name"];input_name=root("capsule",label+":input256",input_raw)
        names=[input_name,owner_name,work_name];assert len(set(names))==3
        before={name:state[name].hex()for name in names}
        reached=record["real_observe_returns"]
        assert type(reached)is int and reached in (0,1)
        assert record["real_observe_attempts"]==reached==record["returned_provider_calls"]==record["expected_provider_calls"]
        assert record["fixture_attempts"]==record["fixture_returns"]==0
        if code:assert owner_after==owner_before
        assert owner_after[160:]==owner_before[160:]and work_after[112:]==work_before[112:]
        if reached:
            observation=bytes.fromhex(record["observation_hex"])
            assert len(observation)==112 and work_after[:112]==observation
        else:
            assert code!=0 and record["observation_hex"]is None and work_after==work_before
        # Entire public800 and complete private2328 are baseline expectations.
        state[owner_name]=owner_after;state[work_name]=work_after
        calls.append(dict(index=len(calls),model_index=model_index,label=label,
            original_model_label=label,original_model_history=history,
            actual_EOI_execution_claimed=False,operation=operation,export=ENTRY_EXPORTS[operation],
            roots=names,history=history,numeric_seeded_state=is_seed,category=record["category"],
            model_provider_reached=bool(reached),expected_provider_model_calls=reached,
            expected_reason=record["reason"],pre_refresh=dict(before),before=before,
            after={name:state[name].hex()for name in names},expected_return=code,
            disposition=STATUS_DISPOSITIONS[code],
            expected_private_changed_on_refusal=(code!=0 and work_after!=work_before),
            expected_stage_changed=(work_after[:112]!=work_before[:112]),
            expected_public_changed=(owner_after!=owner_before),
            expected_observation112_hex=record["observation_hex"],
            expected_no_provider_model_entry=not reached))
        uses.update(names)
    status_counts=collections.Counter(call["expected_return"]for call in calls)
    operation_counts=collections.Counter(call["operation"]for call in calls)
    history_entries=sum(call["history"]is not None for call in calls)
    owner_reuses=sum(count-1 for name,count in uses.items()if roots[name]["role"]=="owner")
    work_reuses=sum(count-1 for name,count in uses.items()if roots[name]["role"]=="work")
    totals=dict(entries=len(calls),allocations=len(roots),root_uses=sum(uses.values()),
        reused_root_uses=sum(count-1 for count in uses.values()),
        input_allocations=sum(row["role"]=="capsule"for row in roots.values()),
        owner_allocations=sum(row["role"]=="owner"for row in roots.values()),
        work_allocations=sum(row["role"]=="work"for row in roots.values()),
        chained_histories=len(history_metadata),history_entries=history_entries,
        continuous_owner_reuses=owner_reuses,continuous_work_reuses=work_reuses,input_refreshes=0,
        successes=status_counts[0],refusals=len(calls)-status_counts[0],
        dispositions={kind:sum(call["disposition"]==kind for call in calls)for kind in DISPOSITIONS},
        operation_counts=dict(operation_counts),status_counts={str(k):status_counts[k]for k in EXPECTED_STATUS_COUNTS},
        numeric_seeded_state_cases=sum(call["numeric_seeded_state"]for call in calls),
        private_changed_refusal_poststates=sum(call["expected_private_changed_on_refusal"]for call in calls),
        stage_changed_poststates=sum(call["expected_stage_changed"]for call in calls),
        public_changed_poststates=sum(call["expected_public_changed"]for call in calls),
        original_model_provider_reaches=sum(call["expected_provider_model_calls"]for call in calls),
        original_model_provider_refusals=sum(call["model_provider_reached"]and call["expected_return"]!=0 for call in calls),
        original_model_local_refusals=sum(call["expected_no_provider_model_entry"]for call in calls),
        journal_records=4*len(calls),entry_source_checks=2*len(calls))
    assert dict(status_counts)==EXPECTED_STATUS_COUNTS
    assert dict(operation_counts)==selection["planned_operations"]
    assert totals==selection["planned_totals"]
    assert len(history_metadata)==6 and owner_reuses==work_reuses==history_entries-len(history_metadata)
    assert set(uses)==set(roots)
    assert all(uses[name]==1 for name,row in roots.items()if row["role"]=="capsule")
    return dict(schema=PLAN_SCHEMA,roots=roots,calls=calls,totals=totals,
        final_payloads={name:raw.hex()for name,raw in state.items()},
        expected_values_frozen_before_subject_entries=True,model_basis=model_source_files(),
        retained_model_sha256=MODEL_RAW_SHA256,selected_model_indices=selection["selected_indices"],
        excluded_shape_indices=selection["excluded_shape_indices"],
        excluded_synthetic_reply_indices=selection["excluded_synthetic_reply_indices"],
        numeric_seeded_state_indices=selection["planned_numeric_seed_indices"],histories=history_metadata,
        numeric_seed_policy="FIRST_PUBLIC_WORK_PAIR_IS_SUPPLIED_DATA_LATER_HISTORY_ROWS_CONTINUE_ACTUAL_BYTES",
        new_oracle_calls=0,fixed_source_baseline_only=True,private2328_is_not_public_ABI=True,
        actual_EOI_execution_or_qualification_claimed=False,actual_EOI_calls=0,
        model_provider_counts_are_not_native_counts=True,
        indirect_provider_call_counts_not_measured=True,owner_never_refreshed=True,
        owner_role_means_entire_public800=True,work_never_refreshed=True,input_never_refreshed=True,
        all2216_private_tail_bytes_preserved=True,private_stage112_may_change=True)


def full_source_basis():
    manifest_path=Path(freeze["source_manifest"]["path"])
    assert identity(manifest_path)==freeze["source_manifest"]
    manifest=json.loads(manifest_path.read_bytes())
    assert manifest["schema"]=="heptakernel.dispatch-witness298.build-input-manifest.v1"
    expected=manifest["sources"]
    actual={}
    for path in ROOT.rglob("*"):
        assert not path.is_symlink()
        if path.is_file():actual[str(path.relative_to(ROOT))]=path
    assert set(actual)==set(expected)
    for name,row in expected.items():
        path=actual[name];raw=path.read_bytes()
        assert len(raw)==row["bytes"]and sha(raw)==row["sha256"],name
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["git_blob"],name
        assert path.stat().st_mode&0o777==row["mode"],name
    return dict(available_source_count=len(expected),all_original_files_equal=True,
        overlay_not_whole_checkout=True)


def immutable_phase_inputs():
    assert FROZEN.read_bytes()==freeze_bytes
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert identity(sys.executable)==freeze["python"]
    for row in freeze["original_compiler_files"]:
        path=Path(row["path"]);actual=identity(path)
        assert all(actual[k]==row[k]for k in actual)
        assert oct(path.stat().st_mode&0o777)==row["mode"]
    assert identity(NATIVE_REPORT)==freeze["native_report"]
    assert identity(freeze["durable_native_report"]["path"])==freeze["durable_native_report"]
    assert NATIVE_REPORT.read_bytes()==Path(freeze["durable_native_report"]["path"]).read_bytes()
    return dict(source_root=full_source_basis(),original_compiler_files=len(freeze["original_compiler_files"]),
        original_native_report_unchanged=True,host_original_unchanged=True)


def source_check(output,inputs):
    """Fresh current/saved103 bytes, nine project ASTs and external host AST."""
    output=Path(output)
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert FROZEN.read_bytes()==freeze_bytes
    assert (output/"tool/host.py").read_bytes()==SCRIPT_ORIGINAL
    assert (output/"tool/host-freeze.json").read_bytes()==freeze_bytes
    fresh_host_ast=sha(ast.dump(ast.parse(Path(__file__).read_bytes()),include_attributes=False).encode())
    assert fresh_host_ast==SCRIPT_AST==freeze["host_ast_sha256"]
    current=native.verify_inputs(output,inputs)
    original=NATIVE_REPORT.read_bytes()
    assert identity(NATIVE_REPORT)==freeze["native_report"]
    assert original==(output/"native-report.original.json").read_bytes()
    native_result=json.loads(original)
    assert native_result["schema"]=="heptakernel.validation-dispatch-witness298-native.v1"
    assert inputs==native_result["source_inputs"]and current==native_result["source_check"]
    assert current["current_source_count"]==len(inputs)==103
    assert set(current["fresh_critical_ASTs"])=={
        "tests/validate_dispatch_witness_build298.py","tests/validate_dispatch_receipt_build295.py",
        "tests/validate_supplied_interval_build245.py",*native.ORACLES}
    assert len(current["fresh_critical_ASTs"])==9 and current["current_and_saved_bytes_equal"]is True
    for name in inputs:
        assert (NATIVE_ROOT/"inputs"/name).read_bytes()==(output/"inputs"/name).read_bytes()
    assert native.source_binding()==native_result["binding"]
    assert identity(freeze["shared_library"]["path"])==freeze["shared_library"]
    return dict(native_sources=current,external_host_AST=fresh_host_ast,
        external_host_current_and_saved_equal=True,original_298_saved_inputs_equal=True,
        available_sources=full_source_basis(),frozen_record_sources=model_source_files(output))


def initial_prefix(plan):
    return dict(schema=COUNTER_SCHEMA,planned_entries=plan["totals"]["entries"],
        phase="INITIAL",attempts=0,returns=0,raw_records=0,verified=0,source_checks=0,
        verified_successes=0,verified_refusals=0,
        verified_dispositions=dict.fromkeys(DISPOSITIONS,0),last_entry=None)


def validate_prefix(prefix,plan,*,complete=False):
    assert type(prefix)is dict and set(prefix)==set(initial_prefix(plan))
    assert prefix["schema"]==COUNTER_SCHEMA and prefix["planned_entries"]==plan["totals"]["entries"]
    for name in ("planned_entries","attempts","returns","raw_records","verified","source_checks",
                 "verified_successes","verified_refusals"):
        assert type(prefix[name])is int and prefix[name]>=0
    a,r,w,v=(prefix[name]for name in ("attempts","returns","raw_records","verified"))
    assert 0<=v<=w<=r<=a<=plan["totals"]["entries"] and a-v<=1
    phase=prefix["phase"]
    assert phase in ("INITIAL","ATTEMPT","RETURN","RAW","VERIFIED","DONE")
    if phase=="INITIAL":assert (a,r,w,v,prefix["last_entry"])==(0,0,0,0,None)
    elif phase=="ATTEMPT":assert (a,r,w)==(v+1,v,v)
    elif phase=="RETURN":assert (a,r,w)==(v+1,v+1,v)
    elif phase=="RAW":assert (a,r,w)==(v+1,v+1,v+1)
    else:assert a==r==w==v
    if phase!="INITIAL":assert prefix["last_entry"]==a-1
    assert a+v<=prefix["source_checks"]<=a+v+1
    assert prefix["verified_successes"]==sum(row["expected_return"]==0 for row in plan["calls"][:v])
    assert prefix["verified_refusals"]==v-prefix["verified_successes"]
    assert prefix["verified_dispositions"]=={
        kind:sum(row["disposition"]==kind for row in plan["calls"][:v])for kind in DISPOSITIONS}
    if complete or phase=="DONE":
        assert phase=="DONE" and a==r==w==v==plan["totals"]["entries"]
        assert prefix["source_checks"]==2*v
        assert prefix["verified_successes"]==plan["totals"]["successes"]
        assert prefix["verified_refusals"]==plan["totals"]["refusals"]
        assert prefix["verified_dispositions"]==plan["totals"]["dispositions"]
    return prefix


def next_prefix(prefix,phase,call):
    updated=json.loads(json.dumps(prefix));index=call["index"]
    if phase=="ATTEMPT":
        assert prefix["phase"]in ("INITIAL","VERIFIED")and index==prefix["verified"]
        assert prefix["source_checks"]==prefix["attempts"]+prefix["verified"]+1
        updated["attempts"]+=1
    elif phase=="RETURN":
        assert prefix["phase"]=="ATTEMPT" and prefix["last_entry"]==index
        updated["returns"]+=1
    elif phase=="RAW":
        assert prefix["phase"]=="RETURN" and prefix["last_entry"]==index
        updated["raw_records"]+=1
    elif phase=="VERIFIED":
        assert prefix["phase"]=="RAW" and prefix["last_entry"]==index
        assert prefix["source_checks"]==prefix["attempts"]+prefix["verified"]+1
        updated["verified"]+=1
        updated["verified_successes"if call["expected_return"]==0 else"verified_refusals"]+=1
        updated["verified_dispositions"][call["disposition"]]+=1
    else:raise AssertionError("Unknown fact phase")
    updated.update(phase=phase,last_entry=index)
    return updated


def persisted_prefix(path,plan):
    path=Path(path)
    try:
        if not path.is_file():
            return dict(state="UNKNOWN",counts=None,reason="No original counters")
        raw=path.read_bytes()
        original=dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw))
    except OSError as error:
        return dict(state="UNKNOWN",counts=None,reason=repr(error),
            counter_io_outcome="ORIGINAL_COUNTER_UNREADABLE")
    try:value=validate_prefix(json.loads(raw),plan)
    except (AssertionError,ValueError,TypeError,KeyError)as error:
        return dict(state="INVALID",counts=None,original=original,reason=repr(error))
    return dict(state="LAST_PERSISTED_PREFIX",counts=value,original=original,
        subject_terminal_result="PASS"if value["phase"]=="DONE"else"UNKNOWN")


class Root:
    """Exclusive complete allocation with exact logical length and two 64-byte guards."""
    def __init__(self,row):
        self.id=row["id"];self.role=row["role"];self.length=row["bytes"]
        assert self.role in ROOT_ROLES and self.length==ROLE_BYTES[self.role]
        payload=bytes.fromhex(row["initial_hex"]);assert len(payload)==self.length
        raw=envelope(self.id,payload);self.owner=C.create_string_buffer(raw,len(raw))
        self.base=C.addressof(self.owner);self.address=self.base+GUARD
        self.metadata=dict(id=self.id,role=self.role,bytes=self.length,allocation_address=self.base,
            address=self.address,allocation_bytes=len(raw))
        assert self.address>0 and self.address%8==0 and self.full()==raw
    def full(self):return bytes(self.owner)
    def arguments(self):return [self.address,self.length]


def validate_allocations(plan,allocations):
    assert type(allocations)is dict and set(allocations)==set(plan["roots"])
    spans=[]
    for name,row in allocations.items():
        assert set(row)=={"id","role","bytes","allocation_address","address","allocation_bytes"}
        expected=plan["roots"][name]
        assert row["id"]==name and row["role"]==expected["role"]in ROOT_ROLES
        assert type(row["bytes"])is int and row["bytes"]==expected["bytes"]==ROLE_BYTES[row["role"]]
        for key in ("allocation_address","address","allocation_bytes"):
            assert type(row[key])is int and 0<row[key]<(1<<64)
        assert row["address"]==row["allocation_address"]+GUARD and row["address"]%8==0
        assert row["allocation_bytes"]==row["bytes"]+2*GUARD
        end=row["allocation_address"]+row["allocation_bytes"];assert end<(1<<64)
        spans.append((row["allocation_address"],end))
    spans.sort();assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    for call in plan["calls"]:
        names=call["roots"];assert len(names)==len(set(names))==3
        assert tuple(allocations[name]["role"]for name in names)==(INPUT_ROLE[call["operation"]],"owner","work")
        assert call["export"]==ENTRY_EXPORTS[call["operation"]]
        for name in names:
            assert len(bytes.fromhex(call["before"][name]))==allocations[name]["bytes"]
    return dict(allocations=len(spans),all_live_allocations_disjoint=True,
        guard_bytes_each_side=GUARD,exact_logical_lengths=True,role_bound_allocations=True,
        operation_specific_input_lengths=True,input_refresh_permitted=False,
        owner_refresh_permitted=False,work_refresh_permitted=False)


def load_library(native_result):
    path=Path(native_result["shared_library"]["path"]);parsed=native.elf(path.read_bytes())
    section=parsed["sections"][".text"];library=C.CDLL(str(path))
    functions={};entries={};bases=set()
    for operation,symbol in ENTRY_EXPORTS.items():
        function=getattr(library,symbol)
        function.argtypes=[C.c_void_p,C.c_size_t]*3;function.restype=C.c_uint64
        address=C.cast(function,C.c_void_p).value;assert address
        offset=parsed["symbols"][symbol]["value"];bases.add(address-offset)
        entries[operation]=dict(export=symbol,function_address=address,export_offset=offset)
        functions[operation]=function
    assert len(bases)==1;base=bases.pop()
    loaded=dict(library=identity(path),load_base=base,text_address=base+section["address"],
        text_bytes=section["size"],text_sha256=sha(section["data"]),entries=entries)
    verify_loaded_record(loaded,native_result);check_loaded(loaded,section["data"])
    return library,functions,loaded,section["data"]


def check_loaded(loaded,expected):
    assert identity(loaded["library"]["path"])==loaded["library"]
    assert len(expected)==loaded["text_bytes"] and sha(expected)==loaded["text_sha256"]
    assert C.string_at(loaded["text_address"],loaded["text_bytes"])==expected
    return loaded["text_sha256"]


def verify_loaded_record(loaded,native_result):
    parsed=native.elf(Path(native_result["shared_library"]["path"]).read_bytes())
    section=parsed["sections"][".text"]
    assert loaded["library"]==native_result["shared_library"]==freeze["shared_library"]
    assert type(loaded["load_base"])is int and loaded["load_base"]>0
    assert loaded["text_address"]==loaded["load_base"]+section["address"]
    assert set(loaded["entries"])==set(ENTRY_EXPORTS)
    for operation,symbol in ENTRY_EXPORTS.items():
        entry=loaded["entries"][operation];offset=parsed["symbols"][symbol]["value"]
        assert set(entry)=={"export","function_address","export_offset"}
        assert entry["export"]==symbol and entry["export_offset"]==offset
        assert entry["function_address"]==loaded["load_base"]+offset
    assert (loaded["text_bytes"],loaded["text_sha256"])==(section["size"],sha(section["data"]))
    complete=native_result["native_text_binding"]["linked_complete_text"]
    assert (complete["address"],complete["bytes"],complete["sha256"])==(
        section["address"],section["size"],sha(section["data"]))
    assert native_result["schema"]=="heptakernel.validation-dispatch-witness298-native.v1"
    assert (native_result["object_count"],native_result["record_count"],
        native_result["export_count"],native_result["external_relocations"],
        native_result["metadata_bytes"])==(6,22,14,13,7232)
    assert set(native_result["native_text_binding"]["objects"])=={"witness","receipt","caller","coordinator","leaf","group"}


def validate_observation(call,observed,allocations,checked,loaded):
    metadata=("index","model_index","label","operation","export","roots","history",
        "numeric_seeded_state","category","model_provider_reached")
    assert set(observed)==set(metadata)|{"return_code","source_check_before",
        "loaded_text_sha256_before","function_address","buffers"}
    for field in metadata:assert observed[field]==call[field]
    assert type(observed["return_code"])is int and 0<=observed["return_code"]<=MASK
    assert observed["return_code"]==call["expected_return"]
    assert observed["source_check_before"]==checked
    assert observed["loaded_text_sha256_before"]==loaded["text_sha256"]
    assert observed["function_address"]==loaded["entries"][call["operation"]]["function_address"]
    assert observed["export"]==loaded["entries"][call["operation"]]["export"]
    assert set(observed["buffers"])==set(call["roots"])
    for name in call["roots"]:
        row=observed["buffers"][name]
        assert set(row)=={"allocation","pre_refresh_hex","before_hex","after_hex"}
        assert row["allocation"]==allocations[name]
        for observed_key,expected_key in (("pre_refresh_hex","pre_refresh"),("before_hex","before"),("after_hex","after")):
            assert row[observed_key]==envelope(name,bytes.fromhex(call[expected_key][name])).hex()
    return True


def verify_records(plan,allocations,observations,journal,prefix,checked,loaded,final_roots):
    """Replay original bytes against frozen records and global root continuity."""
    validate_allocations(plan,allocations);validate_prefix(prefix,plan,complete=True)
    assert len(observations)==len(plan["calls"])and len(journal)==4*len(observations)
    expected=initial_prefix(plan);histories={};continuous=successes=refusals=private_refusals=0
    stage_changes=public_changes=0
    current={name:envelope(name,bytes.fromhex(row["initial_hex"])).hex()
             for name,row in plan["roots"].items()}
    actual_uses=collections.Counter();actual_dispositions=collections.Counter()
    operations=collections.Counter();statuses=collections.Counter()
    for call,(observed,raw_sha)in zip(plan["calls"],observations,strict=True):
        validate_observation(call,observed,allocations,checked,loaded)
        input_name,owner_name,work_name=call["roots"]
        for name in call["roots"]:
            row=observed["buffers"][name];role=allocations[name]["role"]
            assert row["pre_refresh_hex"]==current[name]
            pre_full=bytes.fromhex(row["pre_refresh_hex"])
            before_full=bytes.fromhex(row["before_hex"]);after_full=bytes.fromhex(row["after_hex"])
            assert len(pre_full)==len(before_full)==len(after_full)==allocations[name]["bytes"]+2*GUARD
            for full in (pre_full,before_full,after_full):
                assert full[:GUARD]==guard(name,"before")and full[-GUARD:]==guard(name,"after")
            assert before_full==pre_full  # No root is refreshed, including capsule roots.
            if role=="capsule":assert after_full==before_full
            current[name]=row["after_hex"];actual_uses[name]+=1
        owner_before=bytes.fromhex(observed["buffers"][owner_name]["before_hex"])[GUARD:-GUARD]
        owner_after=bytes.fromhex(observed["buffers"][owner_name]["after_hex"])[GUARD:-GUARD]
        work_before=bytes.fromhex(observed["buffers"][work_name]["before_hex"])[GUARD:-GUARD]
        work_after=bytes.fromhex(observed["buffers"][work_name]["after_hex"])[GUARD:-GUARD]
        assert len(owner_before)==len(owner_after)==800 and len(work_before)==len(work_after)==2328
        operation=observed["operation"];code=observed["return_code"]
        assert operation=="observe"
        assert owner_after[160:]==owner_before[160:]
        assert work_after[112:]==work_before[112:]
        if call["expected_no_provider_model_entry"]:
            assert work_after==work_before and call["expected_observation112_hex"]is None
        else:
            assert work_after[:112].hex()==call["expected_observation112_hex"]
        assert len(bytes.fromhex(observed["buffers"][input_name]["before_hex"])[GUARD:-GUARD])==256
        assert code==call["expected_return"]
        assert owner_after.hex()==call["after"][owner_name]and work_after.hex()==call["after"][work_name]
        if code==0:successes+=1
        else:
            refusals+=1
            assert owner_after==owner_before
            if work_after!=work_before:private_refusals+=1
        assert (code!=0 and work_after!=work_before)==call["expected_private_changed_on_refusal"]
        assert (work_after[:112]!=work_before[:112])==call["expected_stage_changed"]
        assert (owner_after!=owner_before)==call["expected_public_changed"]
        stage_changes+=int(work_after[:112]!=work_before[:112])
        public_changes+=int(owner_after!=owner_before)
        actual_dispositions[STATUS_DISPOSITIONS[code]]+=1
        operations[operation]+=1;statuses[code]+=1
        if call["history"]is not None:
            previous=histories.get(call["history"])
            if previous is not None:
                assert previous["roots"][1:]==call["roots"][1:]
                for name in (owner_name,work_name):
                    assert previous["after"][name]==call["before"][name]==call["pre_refresh"][name]
                continuous+=1
            histories[call["history"]]=call
        else:assert not any(name in old["roots"][1:]for old in histories.values()for name in (owner_name,work_name))
        for offset,phase in enumerate(("ATTEMPT","RETURN","RAW","VERIFIED")):
            if phase in ("ATTEMPT","VERIFIED"):expected["source_checks"]+=1
            expected=next_prefix(expected,phase,call);validate_prefix(expected,plan)
            wanted=dict(entry=call["index"],phase=phase,counters=expected)
            if phase in ("RAW","VERIFIED"):wanted["raw_record_sha256"]=raw_sha
            if phase=="VERIFIED":
                wanted.update(source_check_after=checked,loaded_text_sha256_after=loaded["text_sha256"])
            assert journal[4*call["index"]+offset][0]==wanted
    expected["phase"]="DONE";assert prefix==expected
    assert final_roots==current=={
        name:envelope(name,bytes.fromhex(raw)).hex()for name,raw in plan["final_payloads"].items()}
    assert set(actual_uses)==set(plan["roots"])and sum(actual_uses.values())==plan["totals"]["root_uses"]
    assert sum(n-1 for n in actual_uses.values())==plan["totals"]["reused_root_uses"]
    owner_reuses=sum(n-1 for name,n in actual_uses.items()if allocations[name]["role"]=="owner")
    work_reuses=sum(n-1 for name,n in actual_uses.items()if allocations[name]["role"]=="work")
    assert all(actual_uses[name]==1 for name,row in allocations.items()if row["role"]=="capsule")
    assert (continuous,owner_reuses,work_reuses)==(plan["totals"]["continuous_owner_reuses"],
        plan["totals"]["continuous_owner_reuses"],plan["totals"]["continuous_work_reuses"])
    assert len(histories)==plan["totals"]["chained_histories"]==6
    assert (successes,refusals,private_refusals)==(plan["totals"]["successes"],plan["totals"]["refusals"],
        plan["totals"]["private_changed_refusal_poststates"])
    assert (stage_changes,public_changes)==(plan["totals"]["stage_changed_poststates"],plan["totals"]["public_changed_poststates"])
    assert {kind:actual_dispositions[kind]for kind in DISPOSITIONS}==plan["totals"]["dispositions"]
    assert dict(operations)==plan["totals"]["operation_counts"]
    assert {str(k):statuses[k]for k in EXPECTED_STATUS_COUNTS}==plan["totals"]["status_counts"]
    return dict(status="PASS",observed_entries=len(observations),observed_successes=successes,
        observed_refusals=refusals,continuous_owner_reuses=owner_reuses,continuous_work_reuses=work_reuses,
        observed_refusal_private_changed_public800_preserved=private_refusals,
        observed_private_stage112_changed=stage_changes,observed_public800_changed=public_changes,
        operation_counts=dict(operations),status_counts={str(k):statuses[k]for k in EXPECTED_STATUS_COUNTS},
        dispositions={kind:actual_dispositions[kind]for kind in DISPOSITIONS},journal_records=len(journal),input_refreshes=0,
        full_original_buffers_and_canaries=True,global_actual_root_continuity=True,
        every_input_root_used_once=True,owner_never_refreshed=True,work_never_refreshed=True,
        full_current_and_saved_inputs=True,expected_values_reloaded_from_frozen_records=True,
        all2216_tail_bytes_unchanged=True,all_public_bytes_preserved_on_normal_nonzero=True,
        selected_reference_local_refusal_work_unchanged=True,
        source_reference_counts={key:plan["totals"][key]for key in (
            "original_model_provider_reaches","original_model_provider_refusals","original_model_local_refusals")},
        new_oracle_calls=0,private2328_comparison="FIXED_SOURCE_BASELINE_OBSERVATION_NOT_PUBLIC_ABI",
        indirect_provider_entry_calls=None,indirect_provider_call_counts_measured=False)


def output_files(output):
    output=Path(output)
    assert not any(p.is_symlink()for p in output.rglob("*"))
    return {str(p.relative_to(output)):identity(p)for p in sorted(output.rglob("*"))
            if p.is_file()and p!=output/"report.json"}


def prepare(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    plan=campaign();basis=immutable_phase_inputs()
    original=NATIVE_REPORT.read_bytes();native_result=json.loads(original)
    assert native_result["status"]=="COMPILED"
    (output/"native-report.original.json").write_bytes(original)
    (output/"tool").mkdir()
    (output/"tool/host.py").write_bytes(SCRIPT_ORIGINAL)
    (output/"tool/host-freeze.json").write_bytes(freeze_bytes)
    (output/"tool/retained-model.tar.xz").write_bytes(MODEL_ARCHIVE.read_bytes())
    (output/"tool/ordinary-cases-plan.json").write_bytes(MODEL_PLAN.read_bytes())
    inputs=native.save_inputs(output)
    assert inputs==native_result["source_inputs"]
    checked=source_check(output,inputs)
    assert model_source_files()==plan["model_basis"]
    write_json(output/"campaign.json",plan)
    result=dict(schema=SCHEMA,status="PREPARED",output=str(output),source_inputs=inputs,
        source_check=checked,binding=native_result["binding"],phase_inputs=basis,
        host=identity(__file__),host_freeze=identity(FROZEN),host_ast_sha256=SCRIPT_AST,
        python=identity(sys.executable),campaign=identity(output/"campaign.json"),totals=plan["totals"],
        native_report=identity(NATIVE_REPORT),native_report_saved=identity(output/"native-report.original.json"),
        subject_entry_calls=0,native_library_loaded=False,host_runtime_qualified=False,**scope())
    write_json(output/"report.json",result)
    return result


def run(output):
    result=prepare(output);output=Path(result["output"])
    plan=json.loads((output/"campaign.json").read_bytes());facts=initial_prefix(plan)
    result.update(status="STARTED",subject_entry_calls=None)
    write_json(output/"report.json",result)
    try:
        native_result=native.verify(json.loads(NATIVE_REPORT.read_bytes()))
        assert identity(NATIVE_REPORT)==freeze["native_report"]
        library,functions,loaded,text=load_library(native_result)
        result.update(native_library_loaded=True,loaded=loaded)
        roots={name:Root(row)for name,row in plan["roots"].items()}
        allocations={name:root.metadata for name,root in roots.items()}
        result["ownership"]=validate_allocations(plan,allocations)
        write_json(output/"allocations.json",allocations)
        write_json(output/"counters.json",facts)
        (output/"observations.jsonl").write_bytes(b"");(output/"journal.jsonl").write_bytes(b"")
        def persist(phase,call,**extra):
            nonlocal facts
            updated=next_prefix(facts,phase,call);validate_prefix(updated,plan)
            row=dict(entry=call["index"],phase=phase,counters=updated,**extra)
            # Returned/raw/verified facts advance in memory before journal I/O.
            # ATTEMPT must be durably recorded before crossing the call boundary.
            if phase!="ATTEMPT":facts=updated
            append_line(output/"journal.jsonl",row)
            write_json(output/"counters.json",updated)
            if phase=="ATTEMPT":facts=updated
        for call in plan["calls"]:
            names=call["roots"]
            pre_refresh={name:roots[name].full().hex()for name in names}
            assert pre_refresh=={name:envelope(name,bytes.fromhex(call["pre_refresh"][name])).hex()for name in names}
            before_check=source_check(output,result["source_inputs"])
            assert before_check==result["source_check"]
            before_text=check_loaded(loaded,text);facts["source_checks"]+=1
            before={name:roots[name].full().hex()for name in names}
            assert before=={name:envelope(name,bytes.fromhex(call["before"][name])).hex()for name in names}
            arguments=[value for name in names for value in roots[name].arguments()]
            function=functions[call["operation"]]
            assert call["export"]==loaded["entries"][call["operation"]]["export"]
            persist("ATTEMPT",call)
            code=function(*arguments)
            persist("RETURN",call)
            observed={key:call[key]for key in ("index","model_index","label","operation","export","roots","history","numeric_seeded_state","category","model_provider_reached")}
            observed.update(return_code=code,buffers={
                name:dict(allocation=allocations[name],pre_refresh_hex=pre_refresh[name],
                    before_hex=before[name],after_hex=roots[name].full().hex())for name in names},
                source_check_before=before_check,loaded_text_sha256_before=before_text,
                function_address=loaded["entries"][call["operation"]]["function_address"])
            # No output assertion before the complete original record is fsynced.
            raw_sha=append_line(output/"observations.jsonl",observed)
            persist("RAW",call,raw_record_sha256=raw_sha)
            validate_observation(call,observed,allocations,result["source_check"],loaded)
            after_check=source_check(output,result["source_inputs"])
            assert after_check==result["source_check"]
            after_text=check_loaded(loaded,text);facts["source_checks"]+=1
            persist("VERIFIED",call,raw_record_sha256=raw_sha,
                    source_check_after=after_check,loaded_text_sha256_after=after_text)
        final_roots={name:root.full().hex()for name,root in roots.items()}
        write_json(output/"final-roots.json",final_roots)
        complete=dict(facts,phase="DONE");validate_prefix(complete,plan,complete=True)
        verified=verify_records(plan,allocations,read_lines(output/"observations.jsonl"),
            read_lines(output/"journal.jsonl"),complete,result["source_check"],loaded,final_roots)
        native.verify(native_result)
        assert source_check(output,result["source_inputs"])==result["source_check"]
        check_loaded(loaded,text)
        assert immutable_phase_inputs()==result["phase_inputs"]
        assert len(roots)==len(plan["roots"]) and library is not None
        assert AUDIT["subject_library_loads"]==1 and not AUDIT["rejected_events"]
        facts=complete;write_json(output/"counters.json",complete)
        result.update(status="PASS",subject_entry_calls=facts["returns"],
            host_runtime_qualified=True,verification=verified,actual_facts=facts,
            last_persisted_prefix=persisted_prefix(output/"counters.json",plan),
            all_roots_retained_to_final_readback=True,audit=dict(AUDIT),
            all_artifacts=output_files(output))
        assert result["subject_entry_calls"]==verified["observed_entries"]==facts["verified"]
        write_json(output/"report.json",result)
        return result
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc(),
            subject_entry_calls=None,host_runtime_qualified=False,actual_facts=facts,
            last_persisted_prefix=persisted_prefix(output/"counters.json",plan),audit=dict(AUDIT))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Failure report save failed: "+repr(save_error))
        raise


def verify_saved(report_path):
    """Read original bytes and frozen data; audit mode forbids all library loads."""
    assert AUDIT["mode"]=="saved" and AUDIT["subject_library_loads"]==0
    report_path=Path(report_path).resolve();original_report=report_path.read_bytes()
    report_identity=identity(report_path);result=json.loads(original_report)
    assert result["schema"]==SCHEMA and result["status"]=="PASS"
    output=Path(result["output"]);assert report_path==output/"report.json"
    assert result["host"]==identity(__file__) and result["host_freeze"]==identity(FROZEN)
    assert result["host_ast_sha256"]==SCRIPT_AST and result["python"]==identity(sys.executable)
    assert result["phase_inputs"]==immutable_phase_inputs()
    assert result["source_check"]==source_check(output,result["source_inputs"])
    assert result["campaign"]==identity(output/"campaign.json")
    plan=json.loads((output/"campaign.json").read_bytes())
    assert plan==campaign() and result["totals"]==plan["totals"]
    assert result["all_artifacts"]==output_files(output)
    assert result["native_report"]==identity(NATIVE_REPORT)==freeze["native_report"]
    assert result["native_report_saved"]==identity(output/"native-report.original.json")
    assert NATIVE_REPORT.read_bytes()==(output/"native-report.original.json").read_bytes()
    native_result=native.verify(json.loads(NATIVE_REPORT.read_bytes()))
    assert result["binding"]==native_result["binding"]
    verify_loaded_record(result["loaded"],native_result)
    allocations=json.loads((output/"allocations.json").read_bytes())
    assert result["ownership"]==validate_allocations(plan,allocations)
    facts=json.loads((output/"counters.json").read_bytes())
    verified=verify_records(plan,allocations,read_lines(output/"observations.jsonl"),
        read_lines(output/"journal.jsonl"),facts,result["source_check"],result["loaded"],
        json.loads((output/"final-roots.json").read_bytes()))
    assert result["verification"]==verified and result["actual_facts"]==facts
    assert result["last_persisted_prefix"]==persisted_prefix(output/"counters.json",plan)
    assert result["subject_entry_calls"]==verified["observed_entries"]==facts["returns"]==facts["verified"]
    assert result["native_library_loaded"]is result["host_runtime_qualified"]is result["all_roots_retained_to_final_readback"]is True
    assert result["audit"]["mode"]=="host" and result["audit"]["subject_library_loads"]==1
    assert not result["audit"]["rejected_events"]
    for key,value in scope().items():assert result[key]==value
    native.verify(native_result)
    assert source_check(output,result["source_inputs"])==result["source_check"]
    assert immutable_phase_inputs()==result["phase_inputs"]
    assert result["all_artifacts"]==output_files(output)
    assert report_path.read_bytes()==original_report and identity(report_path)==report_identity
    assert AUDIT["subject_library_loads"]==0 and not AUDIT["rejected_events"]
    return dict(status="SAVED_VERIFIED",saved_phase_subject_entries=0,
        saved_phase_subject_library_loads=0,original_host_report=report_identity,
        original_host_actual_entries=facts["returns"],original_actual_facts=facts,
        verification=verified,audit=dict(AUDIT),additional_object_compiles=0,
        actual_kernel_task_accounting_calls=0,indirect_provider_entry_calls=None,
        indirect_provider_call_counts_measured=False,syscall_complete=False,full_linux_acceptance="HOLD")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory",action="store_true")
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-only",type=Path)
    args=parser.parse_args()
    if args.inventory:
        assert args.output is None and args.verify_only is None
        bootstrap("inventory");plan=campaign()
        result=dict(status="SOURCE_ONLY_INVENTORY",plan=plan,subject_entries=0,additional_object_compiles=0)
    elif args.verify_only:
        assert args.output is None
        bootstrap("saved");result=verify_saved(args.verify_only)
    else:
        assert args.output
        bootstrap("host");result=run(args.output)
        result=dict(status=result["status"],subject_entry_calls=result["subject_entry_calls"],
            actual_facts=result["actual_facts"],verification=result["verification"],
            original_host_report=identity(Path(args.output)/"report.json"),
            additional_object_compiles=0,actual_kernel_task_accounting_calls=0,
            indirect_provider_entry_calls=None,indirect_provider_call_counts_measured=False,syscall_complete=False)
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":main()
