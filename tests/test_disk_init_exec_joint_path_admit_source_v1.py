#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret new private admission, actual full gates and original rollback.

Only privileged prepare is the pinned original current-root boundary model.
The gate, caller, owner, PMM, binder and shadow modules are real HIA source.
Explicit data/provider faults are labelled; no generated subject is executed.
"""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value
    spec.loader.exec_module(value);return value

base=module("admission_original_fixture",ROOT/"tests/test_disk_init_exec_joint_path_reserve_source_v1.py")
author=module("admission_author",ROOT/"tools/author_disk_init_exec_joint_path_admit_v1.py")
model=base.model
SOURCE=author.SOURCE.read_bytes()
BOUND=(ROOT/author.BOUND_SOURCE).read_bytes()
LIVE=(ROOT/"src/disk_init_exec_joint_live_context_v1.hepta").read_bytes()
LIVE_EXPORT="native_disk_init_exec_joint_live_context_v1"
U64,NEG,word,put=base.U64,base.NEG,base.word,base.put
roots=base.roots
sha=lambda raw:hashlib.sha256(raw).hexdigest()
RESULTS=[]

class VM(base.VM):
    def __init__(self,buffers,source=SOURCE,gate_fault=None,gate_status=None,**kwargs):
        super().__init__(buffers,source=source+BOUND+LIVE,**kwargs)
        self.admission_source=source
        self.private_calls=self.bound_calls=self.live_calls=self.cleanup_calls=0
        self.current_caller_return=None
        self.gate_fault,self.gate_status=gate_fault,gate_status
        self.gate_records=[];self.cleanup_records=[];self.boundary_data_faults=[]
        self.snapshots={};self.admission_events=[]
        self.phase_active=None;self.phase_ledger=[];self.phase_seen=set();self.phase_entries=0;self.phase_exits=0

    def phase(self,label,invoke):
        # Preserve the original interpreter's <20M check for each complete
        # existing entry, including every recursive helper and provider call.
        # The new acyclic wrapper has an independent 4096-instruction ceiling.
        assert self.phase_active is None,"nested admission phase"
        assert label not in self.phase_seen,"repeated admission phase"
        assert label in ("retained-caller","complete-bound-gate","original-explicit-abort")
        parent=self.instructions
        assert parent<4096,"unbounded admission wrapper"
        roots=(self.raw,self.context,self.work)
        roots_state=[(r,r.storage,r.storage.data,r.storage.loans,r.storage.writes) for r in roots]
        events_state=(self.provider_calls,self.events)
        before=dict(loans=[len(r.storage.loans) for r in roots],
            writes=[len(r.storage.writes) for r in roots],provider_calls=len(self.provider_calls),
            original_events=len(self.events))
        self.phase_entries+=1;entry_index=self.phase_entries
        self.phase_seen.add(label);self.phase_active=label;self.instructions=0
        completed=False
        try:
            result=invoke();completed=True;return result
        finally:
            count=self.instructions
            self.phase_exits+=1
            assert all(r is saved[0] and r.storage is saved[1] and r.storage.data is saved[2]
                and r.storage.loans is saved[3] and r.storage.writes is saved[4]
                for r,saved in zip((self.raw,self.context,self.work),roots_state,strict=True)),"phase replaced root/loan/write identity"
            assert self.provider_calls is events_state[0] and self.events is events_state[1],"phase replaced provider/event buffers"
            after=dict(loans=[len(r.storage.loans) for r in roots],
                writes=[len(r.storage.writes) for r in roots],provider_calls=len(self.provider_calls),
                original_events=len(self.events))
            self.phase_ledger.append(dict(phase=label,instructions=count,
                original_instruction_limit=20000000,completed=completed,parent_wrapper_instructions=parent,
                entry_index=entry_index,exit_index=self.phase_exits,before=before,after=after,
                same_vm_root_loan_write_event_identities=True))
            self.instructions=parent;self.phase_active=None
            assert sum(row["instructions"] for row in self.phase_ledger)<60000000,"unbounded admission composition"

    def instruction_total(self):
        return self.instructions+sum(row["instructions"] for row in self.phase_ledger)

    def run(self,name,args):
        if name==author.PRIVATE_CALLER:
            self.private_calls+=1
            assert len(args)==3 and all(a is b for a,b in zip(args,(self.raw,self.context,self.work),strict=True))
            assert not self.context.storage.loans and not self.work.storage.loans
            status=self.phase("retained-caller",lambda:super(VM,self).run(name,args))
            self.current_caller_return=status
            self.admission_events.append(dict(kind="actual_retained_caller_return",status=status,clock=model.WRITE_CLOCK))
            if status==0 and self.gate_fault is not None:
                root_name,offset=self.gate_fault
                root=self.context if root_name=="context" else self.work
                assert root_name in ("context","workspace") and not root.storage.loans
                old=root.read(offset,1)
                raw=bytes([old[0]^1]);root.write(offset,raw)
                self.boundary_data_faults.append(dict(root=root_name,offset=offset,before=old.hex(),
                    after=raw.hex(),clock=model.WRITE_CLOCK,
                    scope="Explicit post-caller data fault; not an actual HIA source write."))
            return status
        if name==author.BOUND_EXPORT:
            self.bound_calls+=1
            current,context,work=args
            assert current==self.current_caller_return==0
            assert context.storage is self.context.storage and work.storage is self.work.storage
            assert (context.start,context.size,context.writable)==(0,122880,False)
            assert (work.start,work.size,work.writable)==(0,522800,False)
            assert len(context.storage.loans)==len(work.storage.loans)==1
            before=(bytes(context.storage.data),bytes(work.storage.data))
            counts=(len(context.storage.writes),len(work.storage.writes))
            self.snapshots["gate.context.before"],self.snapshots["gate.workspace.before"]=before
            actual=self.phase("complete-bound-gate",lambda:super(VM,self).run(name,args))
            after=(bytes(context.storage.data),bytes(work.storage.data))
            assert before==after and counts==(len(context.storage.writes),len(work.storage.writes))
            self.snapshots["gate.context.after"],self.snapshots["gate.workspace.after"]=after
            returned=actual if self.gate_status is None else self.gate_status
            self.gate_records.append(dict(current_status=current,actual_status=actual,returned_status=returned,
                source_sha256=sha(BOUND),live_source_sha256=sha(LIVE),
                complete_original_gate_interpreted=True,current_roots_identical=True,
                full_root_readonly=True,context_loans=1,workspace_loans=1,
                explicit_return_injection=self.gate_status,clock=model.WRITE_CLOCK))
            self.admission_events.append(dict(kind="actual_bound_gate_return",actual_status=actual,
                returned_status=returned,clock=model.WRITE_CLOCK))
            return returned
        if name==LIVE_EXPORT:
            self.live_calls+=1
            return super().run(name,args)
        if name==author.ABORT_EXPORT:
            self.cleanup_calls+=1
            assert not self.context.storage.loans and not self.work.storage.loans,"gate loans survived into cleanup"
            assert len(args)==2 and all(a is b for a,b in zip(args,(self.context,self.work),strict=True))
            self.snapshots["cleanup.context.before"]=bytes(self.context.storage.data)
            self.snapshots["cleanup.workspace.before"]=bytes(self.work.storage.data)
            start=len(self.provider_calls)
            status=self.phase("original-explicit-abort",lambda:super(VM,self).run(name,args))
            self.snapshots["cleanup.context.after"]=bytes(self.context.storage.data)
            self.snapshots["cleanup.workspace.after"]=bytes(self.work.storage.data)
            self.cleanup_records.append(dict(status=status,original_abort_interpreted=True,
                original_source_name=author.ORIGINAL_ABORT,
                provider_boundary_calls=len(self.provider_calls)-start,loans_ended_before_cleanup=True,
                clock=model.WRITE_CLOCK))
            self.admission_events.append(dict(kind="actual_original_explicit_abort_return",status=status,clock=model.WRITE_CLOCK))
            return status
        return super().run(name,args)

def execute(vm,kind,buffers):
    if kind=="admit":return vm.run(author.EXPORT,buffers)
    if kind=="abort":return vm.run(author.ABORT_EXPORT,buffers[1:])
    raise AssertionError("unknown admission operation")

def unchanged_source_regions(vm,buffers,before):
    raw,context,work=buffers
    assert bytes(raw.storage.data)==before[0] and not raw.storage.writes,"raw source write"
    assert not any(root.storage.loans for root in buffers),"unended loan"
    wanted=bytearray(before[1]);injections={}
    for fault in vm.boundary_data_faults:
        if fault["root"]=="context":
            at=fault["offset"];wanted[at:at+1]=bytes.fromhex(fault["after"])
            injections[fault["clock"]]=(at,1,fault["after"])
    after=bytes(context.storage.data)
    assert after[:4096]==wanted[:4096] and after[8192:]==wanted[8192:],"source changed non-PMM context"
    for at,count,payload,clock in context.storage.writes:
        assert (clock in injections and (at,count,payload)==injections[clock]) or (4096<=at and at+count<=8192)
    for record in vm.gate_records:assert record["full_root_readonly"]

def verify(vm,buffers,before,origin,status,expected,check,kwargs):
    assert status==expected,"current return mismatch"
    unchanged_source_regions(vm,buffers,before)
    raw,context,work=buffers;w=bytes(work.storage.data)
    if check in ("shape","busy","prepare_failure","inner_rollback"):
        parent_check="rollback" if check=="inner_rollback" else check
        base.verify(vm,buffers,before,origin,status,expected,parent_check,kwargs)
        assert vm.private_calls==1 and vm.bound_calls==vm.live_calls==vm.cleanup_calls==0
    elif check=="success":
        base.assert_success(vm,buffers,before,origin)
        assert vm.private_calls==vm.bound_calls==vm.live_calls==1 and vm.cleanup_calls==0
        assert vm.gate_records[0]["actual_status"]==vm.gate_records[0]["returned_status"]==0
    elif check=="gate_rollback":
        assert vm.private_calls==vm.bound_calls==vm.live_calls==1
        assert vm.cleanup_calls==1,"missing original explicit abort"
        assert vm.aborts==1 and len(vm.provider_calls)==20
        assert vm.cleanup_records[0]["status"]==0
        assert vm.gate_records[0]["returned_status"]==status!=0
        assert bytes(context.storage.data[4096:8192])==before[1][4096:8192],"admission cleanup leaked frames"
        assert w[:256]==bytes(256)
        assert all(word(w,at)==0 for at in base.caller.CAPTURE_READY+(base.caller.BIND_READY,base.caller.PACKET_AT))
        base.assert_report(work,8,0,(U64,U64,U64,0))
    elif check in ("cleanup_busy","cleanup_provider_refusal"):
        assert vm.private_calls==vm.bound_calls==vm.live_calls==vm.cleanup_calls==1
        assert vm.gate_records[0]["actual_status"]==NEG(11)
        assert vm.cleanup_records[0]["status"]==status
        old=vm.snapshots["cleanup.workspace.before"]
        assert w[:256]==old[:256] and w[12288:20480]==old[12288:20480],"failed cleanup lost authority"
        assert w[65536:65600]==old[65536:65600],"failed cleanup replaced observation"
        assert word(w,0)==model.author.MAGIC and word(w,96)==1
        assert word(w,base.caller.BIND_READY)==base.binder.MAGIC and word(w,base.caller.PACKET_AT)==base.binder.PACKET_MAGIC
        assert word(w,65552)==7 and word(w,65592)==0 and status!=0
        if check=="cleanup_busy":
            assert len(vm.provider_calls)==10 and status==NEG(16)
            assert w==old
        else:
            assert len(vm.provider_calls)==11 and status==NEG(5)
            assert sum(call["original_pmm_interpreted"] for call in vm.provider_calls)==10
    elif check=="abort":
        base.verify(vm,buffers,before,origin,status,expected,"abort",kwargs)
        assert vm.private_calls==vm.bound_calls==vm.live_calls==0 and vm.cleanup_calls==1
    else:raise AssertionError("unknown verification "+check)

def run_case(out,label,expected=0,check="success",kind="admit",buffers=None,origin=None,
             root_kwargs=None,source=SOURCE,expected_control=None,**kwargs):
    if buffers is None:buffers,origin=roots(**(root_kwargs or {}))
    assert origin is not None
    for root in buffers:
        assert not root.storage.loans
        root.storage.reads=0;root.storage.writes.clear()
    model.WRITE_CLOCK=0
    before=tuple(bytes(root.storage.data) for root in buffers)
    dest=out/label;dest.mkdir()
    for root,raw in zip(buffers,before,strict=True):(dest/(root.storage.name+".before")).write_bytes(raw)
    vm=VM(buffers,source=source,**kwargs)
    status=None;failure=None;detected=False
    try:
        status=execute(vm,kind,buffers)
        assert vm.instructions<4096,"unbounded admission wrapper"
        assert vm.instruction_total()<60004096,"unbounded admission composition"
        verify(vm,buffers,before,origin,status,expected,check,kwargs)
        if expected_control:raise RuntimeError("Weakening control was not detected")
    except AssertionError as error:
        failure=str(error)
        if expected_control:
            assert failure==expected_control,(failure,expected_control)
            detected=True
        else:raise
    except BaseException as error:
        failure=type(error).__name__+": "+str(error);raise
    finally:
        for root in buffers:(dest/(root.storage.name+".after")).write_bytes(bytes(root.storage.data))
        for name,raw in vm.snapshots.items():(dest/name).write_bytes(raw)
        record=dict(label=label,operation=kind,check=check,status=status,expected=expected,
            source_sha256=sha(source),source_control=expected_control is not None,
            control_detected=detected,verification_error=failure,instructions=vm.instruction_total(),
            wrapper_instructions=vm.instructions,phase_instruction_ledger=vm.phase_ledger,
            phase_entries=vm.phase_entries,phase_exits=vm.phase_exits,
            original_calls=dict(retained_caller=vm.private_calls,full_bound_gate=vm.bound_calls,
                live_context_gate=vm.live_calls,explicit_abort=vm.cleanup_calls,
                prepare_boundary_model=vm.prepares,reserve=vm.reserves,bind=vm.binds,owner_abort=vm.aborts),
            caller_return=vm.current_caller_return,gate_calls=vm.gate_records,cleanup_calls=vm.cleanup_records,
            admission_events=vm.admission_events,original_events=vm.events,boundary_data_faults=vm.boundary_data_faults,
            pmm_provider_calls=vm.provider_calls,shadow_provider_calls=vm.shadow_calls,
            original_pmm_interpretations=sum(c["original_pmm_interpreted"] for c in vm.provider_calls),
            roots=[dict(name=r.storage.name,bytes=r.size,reads=r.storage.reads,ordered_writes=r.storage.writes,
                remaining_loans=len(r.storage.loans)) for r in buffers],
            prepared_packet_origin="Pinned synthetic current-root prepare boundary model; actual privileged prepare is not executed.",
            native_subject_executions=0,guest_executions=0,hardware_publications=0)
        (dest/"trace.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
        if source!=SOURCE:(dest/"source-control.hepta").write_bytes(source)
        if failure:(dest/"verification-error.txt").write_text(failure+"\n")
    row={k:record[k] for k in ("label","status","expected","instructions","source_control","control_detected")}
    row.update(provider_boundary_calls=len(vm.provider_calls),original_pmm_interpretations=record["original_pmm_interpretations"],
        full_bound_gate_entry_attempts=vm.bound_calls,actual_full_bound_gate_calls=len(vm.gate_records),actual_live_gate_calls=vm.live_calls,explicit_abort_entry_attempts=vm.cleanup_calls,actual_explicit_abort_calls=len(vm.cleanup_records),
        actual_shadow_calls=len(vm.shadow_calls))
    RESULTS.append(row);print(json.dumps(row,sort_keys=True),flush=True)
    return buffers,origin

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--smoke",action="store_true")
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    generated,abi=author.compose()
    assert generated==SOURCE and abi==author.ABI.read_bytes()
    assert sha((ROOT/"tests/test_disk_init_exec_joint_path_reserve_source_v1.py").read_bytes())=="23ca42a09b3f1b23aaf8f765adc077ed659850c46eaf50a11cdbd7776597c8d5"
    assert sha((ROOT/"tests/test_disk_init_exec_joint_frames_source_v1.py").read_bytes())=="08de68c3b52cf4bfa0e040634b815e7a667270c014b48c61037265bba43a4796"
    assert sha(BOUND)==author.PINS[author.BOUND_SOURCE]
    assert sha(LIVE)=="ad93914245121df68d2846adb1c70eb520a5706d8b8014ba898ed40302571aa3"
    paths=sorted(p for p in ROOT.rglob("*") if p.is_file() and "validation" not in p.relative_to(ROOT).parts)
    frozen={p.relative_to(ROOT).as_posix():p.read_bytes() for p in paths}
    for name,raw in frozen.items():
        dest=out/"inputs"/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    good,good_origin=run_case(out,"complete-private-admission")
    if not args.smoke:
        for index,name in enumerate(("raw","context","workspace")):
            for delta in (-1,1):
                ds=[0,0,0];ds[index]=delta
                run_case(out,f"invalid-{name}-{delta}",expected=NEG(22),check="shape",root_kwargs=dict(deltas=tuple(ds)))
        run_case(out,"occupied-receipt",expected=NEG(16),check="busy",root_kwargs=dict(receipt_byte=255))
        run_case(out,"caller-prepare-high32",expected=NEG(5),check="prepare_failure",prepare_status=1<<32)
        run_case(out,"caller-original-binding-rollback",expected=NEG(5),check="inner_rollback",packet_fault=0)
        cleared,cleared_origin=run_case(out,"complete-gate-data-refusal",expected=NEG(5),check="gate_rollback",gate_fault=("workspace",24576))
        run_case(out,"complete-gate-shadow-refusal",expected=NEG(5),check="gate_rollback",gate_fault=("workspace",53256))
        run_case(out,"gate-current-high32-refusal",expected=1<<32,check="gate_rollback",gate_status=1<<32)
        run_case(out,"gate-current-wide-negative-refusal",expected=NEG(0x100000005),check="gate_rollback",gate_status=NEG(0x100000005))
        run_case(out,"gate-stale-official-cleanup-busy",expected=NEG(16),check="cleanup_busy",gate_fault=("context",8191))
        retained,retained_origin=run_case(out,"gate-context-refusal-cleanup-provider-refusal",expected=NEG(5),check="cleanup_provider_refusal",
            gate_fault=("context",16),fault=(11,"refuse"))
        run_case(out,"failed-cleanup-authority-rejects-next-admission",expected=NEG(16),check="busy",buffers=retained,origin=retained_origin)
        run_case(out,"retry-original-explicit-abort",kind="abort",check="abort",buffers=retained,origin=retained_origin)
        run_case(out,"reuse-after-gate-cleanup",buffers=cleared,origin=cleared_origin)
        text=SOURCE
        line=('  eja_v6:u64 = call(current,eja_v4,eja_v5) {"function":"'+author.BOUND_EXPORT+'"}\n').encode()
        assert text.count(line)==1
        weakened=text.replace(line,b'  eja_v6:u64 = const() {"value":0}\n',1)
        run_case(out,"control-skip-complete-gate",expected=NEG(5),check="gate_rollback",
            gate_fault=("workspace",24576),source=weakened,expected_control="current return mismatch")
        line=('  eja_v9:u64 = call(ac,aw) {"function":"'+author.ABORT_EXPORT+'"}\n').encode()
        assert text.count(line)==1
        weakened=text.replace(line,b'  eja_v9:u64 = const() {"value":0}\n',1)
        run_case(out,"control-skip-original-cleanup",expected=NEG(5),check="gate_rollback",
            gate_fault=("workspace",24576),source=weakened,expected_control="missing original explicit abort")
        line=b"  ret(eja_v12)\n";assert text.count(line)==1
        weakened=text.replace(line,b"  ret(failed)\n",1)
        run_case(out,"control-ignore-cleanup-error",expected=NEG(16),check="cleanup_busy",
            gate_fault=("context",8191),source=weakened,expected_control="current return mismatch")
        line=b"  _ = loan.end(eja_v4)\n";assert text.count(line)==1
        weakened=text.replace(line,b"",1)
        run_case(out,"control-keep-gate-loan",expected=NEG(5),check="gate_rollback",
            gate_fault=("workspace",24576),source=weakened,expected_control="gate loans survived into cleanup")
        line=b"  branch eja_v8 success() rollback(c,w,eja_v6)\n";assert text.count(line)==1
        weakened=text.replace(line,b"  jump admit(c,w,current)\n",1)
        run_case(out,"control-repeat-bound-phase",source=weakened,expected_control="repeated admission phase")
    assert all((ROOT/name).read_bytes()==raw for name,raw in frozen.items()),"source inputs changed"
    summary=dict(schema="heptakernel.disk-init-exec-joint-path-admit-source-data.v1",status="PASS",
        source_sha256=sha(SOURCE),source_bytes=len(SOURCE),smoke=args.smoke,cases=len(RESULTS),
        fixed_source_cases=sum(not row["source_control"] for row in RESULTS),
        source_weakening_controls=sum(row["source_control"] for row in RESULTS),
        provider_boundary_calls=sum(row["provider_boundary_calls"] for row in RESULTS),
        original_pmm_interpretations=sum(row["original_pmm_interpretations"] for row in RESULTS),
        full_bound_gate_entry_attempts=sum(row["full_bound_gate_entry_attempts"] for row in RESULTS),
        actual_full_bound_gate_calls=sum(row["actual_full_bound_gate_calls"] for row in RESULTS),
        actual_live_gate_calls=sum(row["actual_live_gate_calls"] for row in RESULTS),
        explicit_abort_entry_attempts=sum(row["explicit_abort_entry_attempts"] for row in RESULTS),
        actual_explicit_abort_calls=sum(row["actual_explicit_abort_calls"] for row in RESULTS),
        source_instruction_policy=dict(original_limit_per_complete_entry=20000000,
            maximum_phase_entries=3,wrapper_limit=4096,total_limit=60004096,
            original_interpreter_unchanged=True,nested_or_repeated_phase_rejected=True),
        actual_shadow_calls=sum(row["actual_shadow_calls"] for row in RESULTS),
        actual_hia_source_scope=["admission wrapper","exact retained caller","joint reserve/abort/handoff",
            "original PMM","joint binder","shadow tables","full joint bound context","joint live context"],
        current_call_and_same_allocation_checked=True,original_abort_and_retained_authority_checked=not args.smoke,
        original_observation_semantics_preserved=True,complete_before_after_roots_and_ordered_writes=True,
        prepare_boundary_model=True,privileged_prepare_executed=False,source_inputs_unchanged=True,
        native_subject_executions=0,guest_executions=0,hardware_publications=0,physical_frame_accesses=0,
        complete_graph_stack="SEPARATE_EVIDENCE",runtime_qualified=False,default_runtime_adopted=False,
        cases_summary=RESULTS,inputs=[dict(path=name,bytes=len(raw),sha256=sha(raw)) for name,raw in frozen.items()])
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in summary.items() if k not in ("cases_summary","inputs")},sort_keys=True),flush=True)

if __name__=="__main__":main()
