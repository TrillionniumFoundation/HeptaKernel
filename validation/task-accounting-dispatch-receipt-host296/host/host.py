#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validation-only ordinary dispatch receipt host and saved replay.

Only complete, exact, disjoint owned roots are used. The inherited owner role
means the complete public800 record; embedded provider owner480 is [320,800).
Expectations are immutable completed composed-model bytes, not abstract fixture
scratch. No oracle/author/self-test/compiler is called by this host. All2216 work
bytes are compared as a fixed-source baseline, not a public ABI guarantee.
Saved mode does not load the subject library or call an export.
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
    raise SystemExit("Dispatch-receipt host requires assertions")
HERE=Path(__file__).resolve().parent
ROOT=Path("/workspace/scratch/284970d60e09/local-dispatch-receipt-build295-preparation/source-root")
FROZEN=HERE/"host-freeze.json"
NATIVE_REPORT=Path("/tmp/heptakernel-284970-dispatch-receipt-build295/execution01/native/report.json")
NATIVE_ROOT=NATIVE_REPORT.parent
MASK=(1<<64)-1
ENTRY_EXPORTS=dict(initialize="native_task_accounting_dispatch_receipt_init",
    capture="native_task_accounting_dispatch_receipt_capture",
    observe="native_task_accounting_dispatch_receipt_observe",
    account="native_task_accounting_dispatch_receipt_account")
INPUT_ROLE=dict(initialize="config",capture="capture",observe="receipt",account="query")
ROLE_BYTES=dict(config=256,capture=224,receipt=112,query=64,owner=800,work=2216)
ROOT_ROLES=tuple(ROLE_BYTES)
STATUS_DISPOSITIONS={0:"success",18446744073709551502:"closed",
    18446744073709551541:"exhausted",18446744073709551594:"invalid",18446744073709551605:"stale",
    18446744073709551600:"busy",18446744073709551501:"incomplete"}
EXPECTED_STATUS_COUNTS={0:51,18446744073709551502:7,18446744073709551541:3,
    18446744073709551594:68,18446744073709551605:26,18446744073709551600:5,
    18446744073709551501:4}
MODEL_ARCHIVE=HERE.parent/"source-preparation/retained-composed-report.tar.xz"
MODEL_PLAN=HERE.parent/"source-preparation/ordinary-cases-plan.json"
MODEL_MEMBER="composed-model-report.json"
MODEL_ARCHIVE_BYTES=14644
MODEL_PLAN_BYTES=31607
MODEL_RAW_BYTES=3641092
MODEL_ARCHIVE_SHA256="fb4f793921e06e3d1ac02c23ea9fb806385b7d62a216ef997bc51785a2a99748"
MODEL_PLAN_SHA256="8eb85491301c2e64000e99c51dd5f62de42a3deb604dc3ef81f6260f2a339a7d"
MODEL_RAW_SHA256="3ef0f53d967482120d85ce93974c13c4a35f85413d4b76bc17863ae0e1b29894"
GUARD=64
SCHEMA="heptakernel.local-dispatch-receipt-host296.v1"
PLAN_SCHEMA="heptakernel.dispatch-receipt-cold-record-campaign296.v1"
COUNTER_SCHEMA="heptakernel.dispatch-receipt-fact-prefix296.v1"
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
    global native,freeze,freeze_bytes
    assert mode in ("inventory","host","saved")
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.version_info[:2]==(3,12)
    freeze_bytes=FROZEN.read_bytes();freeze=json.loads(freeze_bytes)
    assert freeze["schema"]=="heptakernel.dispatch-receipt-host296-native-binding.v1"
    assert freeze["native_binding_status"]=="ACTUAL_VERIFIED_NATIVE_REPORT"
    assert freeze["host"]==identity(__file__)
    assert freeze["host_ast_sha256"]==SCRIPT_AST
    assert Path(__file__).read_bytes()==SCRIPT_ORIGINAL
    assert freeze["retained_model_archive"]==identity(MODEL_ARCHIVE)
    assert freeze["ordinary_cases_plan"]==identity(MODEL_PLAN)
    model_source_files()
    for row in freeze["critical_before_import"]:
        assert identity(row["path"])==row
    assert identity(sys.executable)==freeze["python"]
    AUDIT["mode"]=mode
    sys.addaudithook(reject_event)
    sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
    import validate_dispatch_receipt_build295 as build_module
    native=build_module
    assert Path(native.__file__).resolve()==ROOT/"tests/validate_dispatch_receipt_build295.py"
    assert native.ROOT==ROOT and native.ROLES==("receipt","caller","coordinator","leaf","group")
    assert native.EXPORTS==tuple(ENTRY_EXPORTS.values())+(
        "native_task_accounting_supplied_interval_init","native_task_accounting_supplied_interval_advance",
        "native_task_accounting_owned_group_init","native_task_accounting_owned_group_apply",
        "native_task_accounting_owned_group_collect","native_task_accounting_leaf_init",
        "native_task_accounting_leaf_apply","native_task_accounting_leaf_snapshot",
        "native_task_group_accounting_snapshot")
    assert native.ORACLES==("tests/task_accounting_dispatch_receipt_oracle.py",
        "tests/task_accounting_supplied_interval_oracle.py","tests/task_accounting_owned_group_oracle.py",
        "tests/task_accounting_leaf_oracle.py","tests/task_group_accounting_oracle.py")
    assert not AUDIT["rejected_events"]


def guard(root_id,side):
    return bytes.fromhex(sha(("group-adjusted-rusage220:"+root_id+":"+side).encode()))*2


def envelope(root_id,payload):
    return guard(root_id,"before")+payload+guard(root_id,"after")


def scope():
    return dict(validation_tool_not_production_host=True,actual_kernel_task_accounting_sampled=False,
        actual_group_membership_sampled=False,actual_lifecycle_or_reap_ownership_qualified=False,
        actual_clock_capture_or_issuance_qualified=False,actual_EOI_execution_or_qualification_claimed=False,
        actual_EOI_calls=0,actual_scheduler_events_qualified=False,
        direct_provider_entry_calls=0,indirect_provider_entry_calls=None,
        indirect_provider_call_counts_measured=False,provider_control_objects_used=False,
        user_memory_access=False,protected_pointers_tested=False,fault_behavior_qualified=False,
        syscall_complete=False,full_linux_acceptance="HOLD",additional_object_compiles=0,
        additional_prelink_gate_calls=0,concurrent_access_qualified=False,
        intermediate_store_order_observed=False,complete_owned_exact_shape_roots_only=True,
        shape_only_cases_excluded=0,synthetic_provider_reply_cases_excluded=10,
        synthetic_dependent_history_cases_excluded=11,
        numeric_seeded_states_are_real_lifecycle_histories=False,
        owner_refresh_permitted=False,work_refresh_permitted=False,input_refresh_permitted=False,
        private2216_comparison="FIXED_SOURCE_BASELINE_OBSERVATION_NOT_PUBLIC_ABI",
        work_public_bytes=0,private_work_preservation_promised=False,
        owner_role_means_entire_public800=True,embedded_provider_owner_range=[320,800],
        observe_work_preservation_required=True,
        frozen_composed_model_records_reused_without_oracle_execution=True,
        abstract_fixture_private_bytes_used_as_native_expectations=False,new_model_runs=0)


def model_source_files(output=None):
    """Fresh complete composed-report archive/selection bytes and saved copies."""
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
    model_source_files()
    selected=json.loads(MODEL_PLAN.read_bytes())
    assert selected["schema"]=="heptakernel.dispatch-receipt294.native296-ordinary-data-plan.v1"
    assert selected["status"]=="PASSIVE_FROZEN_MODEL_SELECTION_NATIVE_HOST_NOT_STARTED"
    assert selected["model"]["sha256"]==MODEL_RAW_SHA256 and selected["model_member"]==MODEL_MEMBER
    assert selected["archive"]==dict(identity(MODEL_ARCHIVE),
        git_blob=hashlib.sha1(b"blob "+str(MODEL_ARCHIVE.stat().st_size).encode()+b"\0"+MODEL_ARCHIVE.read_bytes()).hexdigest())
    assert all(value==0 for value in selected["executed_by_this_selection"].values())
    with tarfile.open(MODEL_ARCHIVE,"r:xz")as archive:
        matches=[m for m in archive.getmembers()if m.name==MODEL_MEMBER]
        assert len(matches)==1
        member=matches[0]
        assert member.isfile()and not member.issym()and not member.islnk()
        assert member.size==MODEL_RAW_BYTES
        stream=archive.extractfile(member);assert stream is not None
        with stream:raw=stream.read()
    assert len(raw)==MODEL_RAW_BYTES and sha(raw)==MODEL_RAW_SHA256
    model=json.loads(raw);records=model["records"]
    assert model["schema"]=="heptakernel.dispatch-receipt-composed-model-report.v1"
    assert model["status"]=="COMPOSED_PURE_BYTE_MODEL_PASS"and len(records)==164
    assert model["counters"]==dict(attempts=164,returns=164,raw_records=164,verified=164,
        successes=51,refusals=113,direct245_entries=35,direct245_returns=35)
    assert model["pending"]is None and model["error"]is None
    assert model["blocked_events"]==[]and model["forbidden_function_violations"]==[]
    model_scope=model["scope"]
    assert model_scope["composed_models_only"]is model_scope["original245_models_called"]is True
    assert model_scope["all_buffer_values_exact_shape"]is True
    assert model_scope["HIA_compiled"]is model_scope["HIA_interpreted"]is False
    assert model_scope["abstract_fixture_after_scratch_reused"]is False
    assert model_scope["provider_overrides_used"]is model_scope["fault_alias_permission_probe"]is False
    assert model_scope["scheduler_or_EOI_called"]is model_scope["guest_or_CI"]is False
    for key in ("DSO_loads","compiler_calls","decoder_calls","native_entries","old_selftests_called","public_or_work_refreshes_in_history"):
        assert model_scope[key]==0,key
    assert model["source_before"]==model["source_after"]
    model_sources={Path(row["path"]).name:row for row in model["source_before"]}
    for name in native.ORACLES:
        path=ROOT/name;row=model_sources[path.name];current=identity(path)
        assert all(current[k]==row[k]for k in ("bytes","sha256"))
    contract=ROOT/"docs/native-task-accounting-dispatch-receipt-phase-contract-v4.md"
    contract_row=next(row for row in model["source_before"]if row["sha256"]=="38fed324cf196e378a0b9e8d619a33134c7f112ceff3311dd2c5fa070f226fec")
    assert identity(contract)["sha256"]==contract_row["sha256"]
    original_indices=list(range(33))+list(range(45,164))+list(range(173,185))
    assert model["selection"]==dict(selected_indices=original_indices,
        excluded_synthetic_indices=[33]+list(range(164,173)),excluded_dependent_indices=list(range(34,45)))
    assert selected["selected_indices"]==list(range(164))
    assert selected["selected_original_abstract_indices"]==original_indices
    assert selected["excluded_synthetic_reply_indices"]==[33]+list(range(164,173))
    assert selected["excluded_dependent_history_indices"]==list(range(34,45))
    assert [row["index"]for row in records]==list(range(164))
    assert [row["abstract_index"]for row in records]==original_indices
    record_ids=selected["selected_record_identities"]
    assert [row["index"]for row in record_ids]==list(range(164))
    for pinned,record in zip(record_ids,records,strict=True):
        original=json.dumps(record,sort_keys=True,separators=(",",":")).encode()
        assert sha(original)==pinned["sha256"]and record["abstract_index"]==pinned["abstract_index"]
        assert record["returned"]is True and record["actual_status"]==record["expected_status"]
        assert record["native_entries"]==0 and record["abstract_work_after_used_as_expected"]is False
        assert record["synthetic_provider_reply"]is record["synthetic_control_history_dependency"]is False
        assert record["record_after_hex"]==record["expected_record_after_hex"]
    assert selected["planned_operations"]==dict(initialize=29,capture=50,observe=41,account=44)
    assert selected["planned_unsigned_status_counts"]=={str(k):v for k,v in EXPECTED_STATUS_COUNTS.items()}
    histories={}
    for row in records:
        if row["history"]is not None:histories.setdefault(row["history"],[]).append(row["index"])
    assert histories==selected["planned_histories"]
    assert (len(histories),sum(map(len,histories.values())))==(13,46)
    assert (model["history_count"],model["history_entries"],model["pair_count"],model["pair_reuses"])==(13,46,131,33)
    assert selected["planned_numeric_seed_indices"]==[r["index"]for r in records if r["numeric_seeded_state"]]
    assert selected["planned_numeric_seed_dependent_indices"]==[r["index"]for r in records if r["numeric_seed_history_dependency"]]
    return selected,records


def campaign():
    """Construct exact ordinary roots from composed-model bytes; execute no oracle."""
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
        assert type(record)is dict and record["index"]==model_index and record["returned"]is True
        assert record["synthetic_provider_reply"]is False
        assert record["synthetic_control_history_dependency"]is False
        assert record["abstract_work_after_used_as_expected"]is False
        operation=record["operation"];assert operation in ENTRY_EXPORTS
        is_seed=record["numeric_seeded_state"]
        assert type(is_seed)is bool and is_seed==(model_index in selection["planned_numeric_seed_indices"])
        input_raw=bytes.fromhex(record["input_hex"])
        owner_before=bytes.fromhex(record["record_before_hex"])
        owner_after=bytes.fromhex(record["record_after_hex"])
        work_before=bytes.fromhex(record["work_before_hex"])
        work_after=bytes.fromhex(record["work_after_hex"])
        assert len(input_raw)==ROLE_BYTES[INPUT_ROLE[operation]]
        assert len(owner_before)==len(owner_after)==800 and len(work_before)==len(work_after)==2216
        code=record["actual_status"]
        assert type(code)is int and 0<=code<=MASK and code in STATUS_DISPOSITIONS
        assert code==record["expected_status"]
        history=history_map.get(model_index)
        assert record["history"]==history
        unit=record["pair_id"]
        if history is not None:assert unit=="history:"+history
        else:assert unit not in pairs,"Independent case must own a fresh public/work pair"
        if unit not in pairs:
            assert record["pair_reused"]is False
            pairs[unit]=[root("owner",unit+":public800",owner_before),root("work",unit+":private2216",work_before)]
        else:
            assert record["pair_reused"]is True and not is_seed
        owner_name,work_name=pairs[unit]
        assert state[owner_name]==owner_before and state[work_name]==work_before
        label=record["name"];input_name=root(INPUT_ROLE[operation],label+":input",input_raw)
        names=[input_name,owner_name,work_name];assert len(set(names))==3
        before={name:state[name].hex()for name in names}
        if code:assert owner_after==owner_before
        if operation=="observe":assert work_after==work_before
        if operation=="capture"and code==0:assert owner_after[320:800]==owner_before[320:800]
        if not record["reference_provider_entries"]:assert work_after==work_before
        # owner is public800, not embedded owner480; work2216 is a private baseline.
        state[owner_name]=owner_after;state[work_name]=work_after
        calls.append(dict(index=len(calls),model_index=model_index,abstract_index=record["abstract_index"],
            label=label,original_model_label=label,original_model_history=history,
            actual_EOI_execution_claimed=False,operation=operation,export=ENTRY_EXPORTS[operation],
            roots=names,history=history,model_synthetic_predecessor_seed=is_seed,
            original_model_numeric_seeded_state=is_seed,
            original_model_numeric_seed_history_dependency=record["numeric_seed_history_dependency"],
            numeric_seeded_state=is_seed,
            category="numeric-seeded-state"if is_seed else("history"if history is not None else"ordinary-data"),
            expected_reason=record["reason"],pre_refresh=dict(before),before=before,
            after={name:state[name].hex()for name in names},
            expected_return=code,disposition=STATUS_DISPOSITIONS[code],
            expected_private_changed_on_refusal=(code!=0 and work_after!=work_before),
            expected_no_provider_model_entry=not record["reference_provider_entries"]))
        uses.update(names)
    status_counts=collections.Counter(call["expected_return"]for call in calls)
    operation_counts=collections.Counter(call["operation"]for call in calls)
    history_entries=sum(call["history"]is not None for call in calls)
    owner_reuses=sum(count-1 for name,count in uses.items()if roots[name]["role"]=="owner")
    work_reuses=sum(count-1 for name,count in uses.items()if roots[name]["role"]=="work")
    totals=dict(entries=len(calls),allocations=len(roots),root_uses=sum(uses.values()),
        reused_root_uses=sum(count-1 for count in uses.values()),
        input_allocations=sum(row["role"]in INPUT_ROLE.values()for row in roots.values()),
        owner_allocations=sum(row["role"]=="owner"for row in roots.values()),
        work_allocations=sum(row["role"]=="work"for row in roots.values()),
        chained_histories=len(history_metadata),history_entries=history_entries,
        continuous_owner_reuses=owner_reuses,continuous_work_reuses=work_reuses,input_refreshes=0,
        successes=status_counts[0],refusals=len(calls)-status_counts[0],
        dispositions={kind:sum(call["disposition"]==kind for call in calls)for kind in DISPOSITIONS},
        operation_counts=dict(operation_counts),status_counts={str(k):status_counts[k]for k in EXPECTED_STATUS_COUNTS},
        numeric_seeded_state_cases=sum(call["numeric_seeded_state"]for call in calls),
        private_changed_refusal_poststates=sum(call["expected_private_changed_on_refusal"]for call in calls),
        journal_records=4*len(calls),entry_source_checks=2*len(calls))
    assert dict(status_counts)==EXPECTED_STATUS_COUNTS and dict(operation_counts)==selection["planned_operations"]
    assert (totals["entries"],totals["allocations"],totals["root_uses"],totals["reused_root_uses"])==(164,426,492,66)
    assert (totals["input_allocations"],totals["owner_allocations"],totals["work_allocations"])==(164,131,131)
    assert (history_entries,len(history_metadata),owner_reuses,work_reuses)==(46,13,33,33)
    assert totals["numeric_seeded_state_cases"]==len(selection["planned_numeric_seed_indices"])
    assert totals["private_changed_refusal_poststates"]==11
    assert totals["journal_records"]==656 and totals["entry_source_checks"]==328
    assert set(uses)==set(roots)
    assert all(uses[name]==1 for name,row in roots.items()if row["role"]in INPUT_ROLE.values())
    return dict(schema=PLAN_SCHEMA,roots=roots,calls=calls,totals=totals,
        final_payloads={name:raw.hex()for name,raw in state.items()},
        expected_values_frozen_before_subject_entries=True,model_basis=model_source_files(),
        retained_model_sha256=MODEL_RAW_SHA256,selected_model_indices=selection["selected_indices"],
        selected_original_abstract_indices=selection["selected_original_abstract_indices"],
        excluded_synthetic_reply_indices=selection["excluded_synthetic_reply_indices"],
        excluded_dependent_history_indices=selection["excluded_dependent_history_indices"],
        numeric_seeded_state_indices=selection["planned_numeric_seed_indices"],histories=history_metadata,
        original_numeric_seed_flags_preserved=True,
        inherited_model_synthetic_predecessor_seed_field_means_numeric_seed_only=True,new_oracle_calls=0,
        fixed_source_baseline_only=True,private2216_is_not_public_ABI=True,
        actual_EOI_execution_or_qualification_claimed=False,actual_EOI_calls=0,
        model_provider_counts_are_not_native_counts=True,
        indirect_provider_call_counts_not_measured=True,owner_never_refreshed=True,
        owner_role_means_entire_public800=True,work_never_refreshed=True,input_never_refreshed=True)


def full_source_basis():
    manifest_path=Path(freeze["source_manifest"]["path"])
    assert identity(manifest_path)==freeze["source_manifest"]
    manifest=json.loads(manifest_path.read_bytes())
    assert manifest["schema"]=="heptakernel.dispatch-receipt295.build-input-manifest.v1"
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
    """Fresh current/saved95 source bytes, seven project ASTs and external host AST."""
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
    assert inputs==native_result["source_inputs"]and current==native_result["source_check"]
    assert current["current_source_count"]==len(inputs)==95
    assert set(current["fresh_critical_ASTs"])=={
        "tests/validate_dispatch_receipt_build295.py","tests/validate_supplied_interval_build245.py",
        *native.ORACLES}
    assert len(current["fresh_critical_ASTs"])==7 and current["current_and_saved_bytes_equal"]is True
    for name in inputs:
        assert (NATIVE_ROOT/"inputs"/name).read_bytes()==(output/"inputs"/name).read_bytes()
    assert native.source_binding()==native_result["binding"]
    assert identity(freeze["shared_library"]["path"])==freeze["shared_library"]
    return dict(native_sources=current,external_host_AST=fresh_host_ast,
        external_host_current_and_saved_equal=True,original_295_saved_inputs_equal=True,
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
    assert (native_result["object_count"],native_result["record_count"],
        native_result["export_count"],native_result["external_relocations"],
        native_result["metadata_bytes"])==(5,20,13,12,6560)
    assert set(native_result["native_text_binding"]["objects"])=={"receipt","caller","coordinator","leaf","group"}


def validate_observation(call,observed,allocations,checked,loaded):
    metadata=("index","model_index","label","operation","export","roots","history",
        "model_synthetic_predecessor_seed","numeric_seeded_state")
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
    assert len(observations)==len(plan["calls"]) and len(journal)==4*len(observations)
    expected=initial_prefix(plan);histories={};continuous=successes=refusals=private_refusals=0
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
            assert before_full==pre_full  # No root is refreshed, including input roots.
            if role in INPUT_ROLE.values():assert after_full==before_full
            current[name]=row["after_hex"];actual_uses[name]+=1
        owner_before=bytes.fromhex(observed["buffers"][owner_name]["before_hex"])[GUARD:-GUARD]
        owner_after=bytes.fromhex(observed["buffers"][owner_name]["after_hex"])[GUARD:-GUARD]
        work_before=bytes.fromhex(observed["buffers"][work_name]["before_hex"])[GUARD:-GUARD]
        work_after=bytes.fromhex(observed["buffers"][work_name]["after_hex"])[GUARD:-GUARD]
        assert len(owner_before)==len(owner_after)==800 and len(work_before)==len(work_after)==2216
        operation=observed["operation"];code=observed["return_code"]
        if operation=="observe":assert work_after==work_before
        if operation=="capture"and code==0:assert owner_after[320:800]==owner_before[320:800]
        assert len(bytes.fromhex(observed["buffers"][input_name]["before_hex"])[GUARD:-GUARD])==ROLE_BYTES[INPUT_ROLE[operation]]
        assert code==call["expected_return"]
        assert owner_after.hex()==call["after"][owner_name] and work_after.hex()==call["after"][work_name]
        if code==0:successes+=1
        else:
            refusals+=1
            assert owner_after==owner_before
            if work_after!=work_before:private_refusals+=1
        assert (code!=0 and work_after!=work_before)==call["expected_private_changed_on_refusal"]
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
    assert set(actual_uses)==set(plan["roots"]) and sum(actual_uses.values())==plan["totals"]["root_uses"]
    assert sum(n-1 for n in actual_uses.values())==plan["totals"]["reused_root_uses"]
    owner_reuses=sum(n-1 for name,n in actual_uses.items()if allocations[name]["role"]=="owner")
    work_reuses=sum(n-1 for name,n in actual_uses.items()if allocations[name]["role"]=="work")
    assert all(actual_uses[name]==1 for name,row in allocations.items()if row["role"]in INPUT_ROLE.values())
    assert (continuous,owner_reuses,work_reuses)==(plan["totals"]["continuous_owner_reuses"],plan["totals"]["continuous_owner_reuses"],plan["totals"]["continuous_work_reuses"])
    assert len(histories)==plan["totals"]["chained_histories"]
    assert (successes,refusals,private_refusals)==(plan["totals"]["successes"],plan["totals"]["refusals"],
        plan["totals"]["private_changed_refusal_poststates"])
    assert {kind:actual_dispositions[kind]for kind in DISPOSITIONS}==plan["totals"]["dispositions"]
    assert dict(operations)==plan["totals"]["operation_counts"]
    assert {str(k):statuses[k]for k in EXPECTED_STATUS_COUNTS}==plan["totals"]["status_counts"]
    return dict(status="PASS",observed_entries=len(observations),observed_successes=successes,
        observed_refusals=refusals,continuous_owner_reuses=owner_reuses,continuous_work_reuses=work_reuses,
        observed_refusal_private_changed_owner800_preserved=private_refusals,
        operation_counts=dict(operations),status_counts={str(k):statuses[k]for k in EXPECTED_STATUS_COUNTS},
        dispositions={kind:actual_dispositions[kind]for kind in DISPOSITIONS},journal_records=len(journal),input_refreshes=0,
        full_original_buffers_and_canaries=True,global_actual_root_continuity=True,
        every_input_root_used_once=True,owner_never_refreshed=True,work_never_refreshed=True,
        full_current_and_saved_inputs=True,expected_values_reloaded_from_frozen_records=True,
        new_oracle_calls=0,private2216_comparison="FIXED_SOURCE_BASELINE_OBSERVATION_NOT_PUBLIC_ABI",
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
            observed={key:call[key]for key in ("index","model_index","label","operation","export","roots","history","model_synthetic_predecessor_seed","numeric_seeded_state")}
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
