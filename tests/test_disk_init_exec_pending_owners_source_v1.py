#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the five-word owners snapshot over independently owned byte arrays."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def forbid_external(event,args):
    if event in ("subprocess.Popen","os.system","os.posix_spawn","os.fork",
                 "ctypes.dlopen","ctypes.dlsym","socket.__new__","socket.connect"):
        raise RuntimeError("owned-byte test forbids "+event)
sys.addaudithook(forbid_external)
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);sys.modules[name]=result
    spec.loader.exec_module(result);return result
pending=module("owners_original_pending",ROOT/"tests/test_disk_init_current_mm_pending_source_v1.py")
admission,base,model=pending.admission,pending.base,pending.model
word,put,NEG,U64=pending.word,pending.put,pending.NEG,pending.U64
sha=lambda raw:hashlib.sha256(raw).hexdigest()
EXPORT="native_disk_init_exec_pending_owners_v1"
TABLE="native_disk_init_exec_terminal_tables_v1"
SOURCE=(ROOT/"src/disk_init_exec_pending_owners_v1.hepta").read_bytes()
TABLE_SOURCE=(ROOT/"src/disk_init_exec_terminal_tables_v1.hepta").read_bytes()
PREFIX,OWNER_SIZE,FULL=522800,65600,588400
TABLE_AT,TABLE_END=81984,98368
ROWS=[]
def dump(path,value):
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def view_row(v):
    return dict(root=v.storage.name,start=v.start,bytes=v.size,writable=v.writable,
                loan=v.loan,ancestors=list(v.ancestors))
class VM(pending.VM):
    def __init__(self,buffers,full_work,source=SOURCE,table_return=None):
        super().__init__(buffers,pending_source=pending.SOURCE+TABLE_SOURCE+source)
        assert full_work.storage is buffers[2].storage
        self.full_work=full_work;self.owners_source=source;self.table_return=table_return
        self.owners_active=False;self.owners_entries=0;self.owners_counter=[]
        self.table_records=[];self.prefix_view=None;self.outer_context=None
    def run(self,name,args):
        if name==EXPORT:
            assert not self.owners_active and self.owners_entries==0
            assert self.phase_active is None
            assert args[2] is self.full_work and args[1].storage is self.context.storage
            self.owners_entries+=1;self.owners_active=True;self.outer_context=args[1]
            before=self.instructions;completed=False
            identity=[(v.storage,v.storage.data,v.storage.loans,v.storage.writes)
                      for v in (self.raw,self.context,self.work)]
            try:
                result=base.VM.run(self,name,args);completed=True;return result
            finally:
                self.owners_active=False
                assert all(v.storage is row[0] and v.storage.data is row[1] and
                    v.storage.loans is row[2] and v.storage.writes is row[3]
                    for v,row in zip((self.raw,self.context,self.work),identity,strict=True))
                self.owners_counter.append(dict(before=before,after=self.instructions,
                    delta=self.instructions-before,completed=completed,
                    original_instruction_limit=20000000,counter_reset=False))
        if self.owners_active and name==TABLE:
            status,context,work=args
            assert self.prefix_view is None and self.pending_entries==0
            assert context is self.outer_context and status==0
            assert work.storage is self.work.storage
            assert (work.start,work.size,work.writable)==(0,PREFIX,True)
            assert work.loan is not None and work.ancestors==()
            assert work.storage.loans=={work.loan:work}
            self.prefix_view=work;first=self.instructions
            actual=base.VM.run(self,name,args)
            assert work.storage.loans=={work.loan:work}
            returned=actual if self.table_return is None else self.table_return
            self.table_records.append(dict(actual_status=actual,returned_status=returned,
                explicit_return_injection=self.table_return,input_views=[view_row(context),view_row(work)],
                first_instruction=first,last_instruction=self.instructions,
                actual_complete_provider_source_interpreted=True))
            return returned
        if self.pending_active and name in (pending.author.BOUND,pending.author.OWNER):
            first=self.instructions;prefix=self.prefix_view
            assert prefix is not None and prefix.storage.loans[prefix.loan] is prefix
            if name==pending.author.BOUND:
                status,context,work=args
                assert status==0 and context is self.outer_context
                assert (context.start,context.size,context.writable)==(0,122880,False)
                assert context.ancestors==() and context.storage.loans=={context.loan:context}
                assert work.storage is self.work.storage
                assert (work.start,work.size,work.writable)==(0,PREFIX,False)
                assert work.ancestors==(prefix.loan,)
                assert work.storage.loans=={prefix.loan:prefix,work.loan:work}
                views=(context,work);kind="bound"
            else:
                pool,claim,state=args
                assert pool.storage is claim.storage is self.context.storage
                assert state.storage is self.work.storage
                assert (pool.start,pool.size,pool.writable)==(40960,12288,False)
                assert (claim.start,claim.size,claim.writable)==(53312,12288,False)
                assert (state.start,state.size,state.writable)==(pending.STAGING,8192,False)
                assert pool.ancestors==claim.ancestors==(self.outer_context.loan,)
                assert pool.storage.loans=={self.outer_context.loan:self.outer_context,
                                           pool.loan:pool,claim.loan:claim}
                assert state.ancestors==(prefix.loan,)
                assert state.storage.loans=={prefix.loan:prefix,state.loan:state}
                views=(pool,claim,state);kind="owner"
            before=tuple(v.read(0,v.size) for v in views)
            counts=tuple(len(v.storage.writes) for v in views)
            key=str(len(self.pending_records))+"-"+kind
            for i,raw in enumerate(before):self.pending_snapshots[key+"-arg"+str(i)+".before"]=raw
            actual=base.VM.run(self,name,args)
            after=tuple(v.read(0,v.size) for v in views)
            assert before==after and counts==tuple(len(v.storage.writes) for v in views)
            for i,raw in enumerate(after):self.pending_snapshots[key+"-arg"+str(i)+".after"]=raw
            self.pending_records.append(dict(provider=name,actual_status=actual,returned_status=actual,
                explicit_return_injection=None,actual_complete_source_interpreted=True,
                first_instruction=first,last_instruction=self.instructions,instructions=self.instructions-first,
                input_views=[dict(**view_row(v),sha256=sha(raw))
                             for v,raw in zip(views,before,strict=True)],
                exact_outer_prefix_ancestor_checked=True,all_inputs_unchanged=True,clock=model.WRITE_CLOCK))
            return actual
        return super().run(name,args)

def roots(kind="saved",context_delta=0,work_delta=0):
    buffers,origin=pending.original_roots(kind)
    if context_delta:
        raw=bytes(buffers[1].storage.data)
        raw=raw[:122880+context_delta] if context_delta<0 else raw+bytes(context_delta)
        buffers[1]=model.root(raw,"context",True)
    # Establish the final allocation before constructing the VM or invoking HIA.
    # The original caller receives only its existing prefix descriptor.
    raw=bytes(buffers[2].storage.data)+bytes([0xa6])*(FULL-PREFIX)
    raw=raw[:FULL+work_delta] if work_delta<0 else raw+bytes(work_delta)
    full=model.root(raw,"workspace",True)
    buffers[2]=model.View(full.storage,0,PREFIX,True)
    return buffers,full,origin

def save_roots(dest,buffers,suffix):
    for v in buffers:(dest/(v.storage.name+"."+suffix)).write_bytes(bytes(v.storage.data))

def replay(before,writes,after):
    actual=bytearray(before);last=0
    for at,count,payload,clock in writes:
        raw=bytes.fromhex(payload);assert count==len(raw) and clock>last
        assert 0<=at<=len(actual) and 0<=count<=len(actual)-at
        actual[at:at+count]=raw;last=clock
    assert bytes(actual)==after,"ordered write replay mismatch"

def admit(out,kind="saved"):
    buffers,full,origin=roots(kind);model.WRITE_CLOCK=0
    vm=VM(buffers,full);dest=out/("producer-"+kind);dest.mkdir()
    before=pending.make_snapshot(buffers);save_roots(dest,buffers,"before")
    status=None;error=None
    try:
        status=vm.run(admission.author.EXPORT,buffers)
        admission.verify(vm,buffers,before,origin,status,0,"success",{})
        assert status==vm.completed_admission_status==0 and vm.instructions<4096
        assert not any(v.storage.loans for v in buffers)
        full.write(65600,bytes([0xa5])*(TABLE_END-65600))
        full.write(65600+6144,model.words(pending.author.MM_MAGIC))
    except BaseException as caught:
        error=repr(caught);raise
    finally:
        save_roots(dest,buffers,"after")
        for name,raw in vm.snapshots.items():(dest/name).write_bytes(raw)
        dump(dest/"trace.json",dict(status=status,error=error,phase_ledger=vm.phase_ledger,
             wrapper_instructions=vm.instructions,original_pmm_calls=vm.provider_calls,
             original_events=vm.events,admission_events=vm.admission_events,
             writes=[v.storage.writes for v in buffers],allocated_work_bytes=len(full.storage.data),
             original_caller_view_bytes=PREFIX,allocation_never_resized_after_admission=True))
    return buffers,full,vm
def expected_tables(context,work):
    out=bytearray(16384);generation=word(context,8208)+1
    active=(generation-1)&1;target=word(context,80+8*active)
    fields=[int.from_bytes(b"HKXTT001","little"),1,16384,4096,
        word(context,32),word(context,40),word(context,56),word(work,176),word(work,184),
        word(context,64),word(context,80),word(context,88),word(context,8208),generation,
        word(context,280),active,target,word(work,176)|7,target|7,
        65600,71744,49152,4096,8192,12288,8,1]
    for i,value in enumerate(fields):put(out,8*i,value)
    out[4096:12288]=work[49152:57344];put(out,4104,target|7)
    return bytes(out)

def verify(vm,buffers,full,before,status,expected,counts,shape,provider,positive):
    assert status==expected,"current owners return mismatch"
    assert not any(v.storage.loans for v in buffers),"unended owner loan"
    assert len(vm.provider_calls)==counts["pmm"],"snapshot performed PMM operation"
    assert len(vm.phase_ledger)==counts["phases"],"snapshot reset an admission phase"
    assert len(vm.owners_counter)==1 and vm.owners_counter[0]["completed"]
    assert vm.owners_counter[0]["counter_reset"] is False and vm.instructions<20000000
    if positive:
        assert vm.completed_admission_status==0,"positive has no current admission return"
        assert full.storage is buffers[2].storage and len(full.storage.data)==FULL
    for i in (0,1):
        assert bytes(buffers[i].storage.data)==before[i],"snapshot wrote source"
        assert len(buffers[i].storage.writes)==counts["writes"][i],"snapshot source write event"
    work=bytes(full.storage.data);writes=full.storage.writes[counts["writes"][2]:]
    for i,v in enumerate(buffers):
        replay(before[i],v.storage.writes[counts["writes"][i]:],bytes(v.storage.data))
    if shape:
        assert before==pending.make_snapshot(buffers),"invalid extent changed bytes"
        assert counts["writes"]==[len(v.storage.writes) for v in buffers]
        assert counts["reads"]==[v.storage.reads for v in buffers],"invalid extent read payload"
        assert not vm.table_records and not vm.pending_records
        return
    if provider:
        assert len(vm.table_records)==1,"missing terminal provider"
        assert vm.pending_entries==1,"missing pending constructor"
        assert [r["provider"] for r in vm.pending_records]==[pending.author.BOUND,pending.author.OWNER],"incomplete original providers"
        assert all(r["actual_status"]==0 for r in vm.pending_records)
        assert vm.table_records[0]["actual_status"]==0
        assert work[65600:73792]==pending.expected_state(before[1],before[2]),"pending state mismatch"
        assert work[73792:81984]==bytes(8192),"pending staging not clear"
        assert work[TABLE_AT:TABLE_END]==expected_tables(before[1],before[2]),"terminal-table oracle mismatch"
    else:
        assert not vm.table_records and not vm.pending_records and vm.pending_entries==0
        assert work[:PREFIX]==before[2][:PREFIX],"refusal touched provider prefix"
    assert work[:65600]==before[2][:65600] and work[TABLE_END:PREFIX]==before[2][TABLE_END:PREFIX],"preserved prefix changed"
    assert all((65600<=at and at+size<=TABLE_END) or (PREFIX<=at and at+size<=FULL)
               for at,size,_,_ in writes),"write outside candidate regions"
    if status:
        assert work[PREFIX:FULL]==bytes(OWNER_SIZE),"refusal retained owner snapshot"
    else:
        wanted=bytearray(before[1][:OWNER_SIZE]);wanted[4096:12288]=pending.expected_state(before[1],before[2])
        assert work[PREFIX:FULL]==bytes(wanted),"complete owners snapshot mismatch"
        assert work[PREFIX+40960:PREFIX+53248]==before[1][40960:53248]
        assert work[PREFIX+53312:PREFIX+65600]==before[1][53312:65600]
def run_case(out,label,buffers,full,vm=None,current=0,expected=0,shape=False,
             provider=True,source=SOURCE,table_return=None,control=None,positive=False):
    if vm is None:
        model.WRITE_CLOCK=0;vm=VM(buffers,full,source,table_return)
    else:
        assert positive and current==vm.completed_admission_status==0 and source==SOURCE
    assert not any(v.storage.loans for v in buffers)
    dest=out/label;dest.mkdir();before=pending.make_snapshot(buffers)
    save_roots(dest,buffers,"before")
    counts=dict(writes=[len(v.storage.writes) for v in buffers],
                reads=[v.storage.reads for v in buffers],pmm=len(vm.provider_calls),
                phases=len(vm.phase_ledger),instructions=vm.instructions)
    status=None;failure=None;detected=False;context=None
    try:
        context=buffers[1].borrow(0,buffers[1].size,False)
        status=vm.run(EXPORT,[current,context,full]);context.end();context=None
        verify(vm,buffers,full,before,status,expected,counts,shape,provider,positive)
        if control:raise RuntimeError("source weakening not detected")
    except AssertionError as error:
        failure=str(error)
        if control:
            assert failure==control,(failure,control);detected=True
        else:raise
    except BaseException as error:
        failure=type(error).__name__+": "+str(error);raise
    finally:
        if context is not None and context.loan in context.storage.loans:
            if not any(context.loan in v.ancestors for v in context.storage.loans.values()):context.end()
        save_roots(dest,buffers,"after")
        for name,raw in vm.pending_snapshots.items():(dest/name).write_bytes(raw)
        record=dict(label=label,status=status,expected=expected,current_argument=current,
            control=control,control_detected=detected,verification_error=failure,
            provenance="same actual admission VM/current return/allocation" if positive
                       else "independent comparison bytes; no new allocation authority",
            actual_current_admission_return=vm.completed_admission_status,
            owners_instruction_counter=vm.owners_counter,pending_instruction_counter=vm.pending_counter_boundaries,
            original_instruction_limit=20000000,helper_provider_resets=0,
            table_provider=vm.table_records,ordinary_providers=vm.pending_records,
            original_admission_phase_ledger=vm.phase_ledger,
            snapshot_pmm_calls=vm.provider_calls[counts["pmm"]:],
            source_sha256=sha(source),terminal_source_sha256=sha(TABLE_SOURCE),
            roots=[dict(name=v.storage.name,view_bytes=v.size,allocation_bytes=len(v.storage.data),
                before_sha256=sha(before[i]),after_sha256=sha(bytes(v.storage.data)),
                reads=v.storage.reads-counts["reads"][i],
                ordered_writes=v.storage.writes[counts["writes"][i]:],
                remaining_loans=len(v.storage.loans)) for i,v in enumerate(buffers)],
            native_subject_executions=0,guest_executions=0,hardware_publications=0,
            runtime_qualified=False,default_runtime_adopted=False)
        dump(dest/"trace.json",record)
        if source!=SOURCE:(dest/"source-control.hepta").write_bytes(source)
        if failure:(dest/"verification-error.txt").write_text(failure+"\n")
    row=dict(label=label,status=status,expected=expected,control=control,
             control_detected=detected,instructions=vm.instructions-counts["instructions"],
             terminal_calls=len(vm.table_records),ordinary_provider_calls=len(vm.pending_records),
             same_actual_admission=positive)
    ROWS.append(row);print(json.dumps(row,sort_keys=True),flush=True)
    return row

def comparison(frozen,context_delta=0,work_delta=0):
    a,b,c=frozen
    if context_delta:b=b[:len(b)+context_delta] if context_delta<0 else b+bytes(context_delta)
    if work_delta:c=c[:len(c)+work_delta] if work_delta<0 else c+bytes(work_delta)
    raw=model.root(a,"raw",False);context=model.root(b,"context",True)
    full=model.root(c,"workspace",True);work=model.View(full.storage,0,PREFIX,True)
    return [raw,context,work],full

def changed_source(old,new):
    assert SOURCE.count(old)==1
    return SOURCE.replace(old,new,1)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--smoke",action="store_true")
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    frozen=pending.freeze_inputs(out)
    extra=["tests/test_disk_init_exec_pending_owners_source_v1.py",
           "src/disk_init_exec_pending_owners_v1.hepta",
           "tools/author_disk_init_exec_pending_owners_v1.py",
           "compatibility/disk-init-exec-pending-owners-v1-abi.json",
           "src/disk_init_exec_terminal_tables_v1.hepta",
           "compatibility/disk-init-exec-terminal-tables-v1-abi.json"]
    for name in extra:
        raw=(ROOT/name).read_bytes();target=out/"inputs"/name
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        frozen[name]=dict(bytes=len(raw),sha256=sha(raw))
    dump(out/"all-inputs.json",frozen)
    assert sha(SOURCE)=="1c902c7777194cda576b10241657b694fb40d4f66055d89794856f057a387281"
    assert sha(TABLE_SOURCE)=="a1b1dc085e4bf6a89f6cb5ca12cecef3afd32998e9542cabee8074b2aa611df2"
    assert frozen["tests/test_disk_init_current_mm_pending_source_v1.py"]["sha256"]=="1de83fcaf62535fd32835da13f87e9a244de2ac33198ff003b7c78c89bf5ac9b"
    assert frozen["tests/test_disk_init_exec_joint_frames_source_v1.py"]["sha256"]=="08de68c3b52cf4bfa0e040634b815e7a667270c014b48c61037265bba43a4796"
    auth=module("owners_author",ROOT/"tools/author_disk_init_exec_pending_owners_v1.py")
    authored,abi,_=auth.build();assert authored==SOURCE
    assert abi==(ROOT/"compatibility/disk-init-exec-pending-owners-v1-abi.json").read_bytes()
    completed=False;failure=None;saved=None
    try:
        for kind in (("saved",) if args.smoke else ("saved","two-arenas","anonymous")):
            buffers,full,vm=admit(out,kind)
            if kind=="saved":saved=pending.make_snapshot(buffers)
            run_case(out,"same-allocation-"+kind,buffers,full,vm=vm,
                     current=vm.completed_admission_status,positive=True)
        if not args.smoke:
            for target in ("context","workspace"):
                for delta in (-1,1):
                    buffers,full=comparison(saved,context_delta=delta if target=="context" else 0,
                                            work_delta=delta if target=="workspace" else 0)
                    run_case(out,"shape-"+target+"-"+str(delta),buffers,full,expected=NEG(22),shape=True,provider=False)
            for i,status in enumerate((1,1<<32,NEG(5),NEG(0x100000005),U64)):
                buffers,full=comparison(saved)
                run_case(out,"current-nonzero-"+str(i),buffers,full,current=status,expected=status,provider=False)
                buffers,full=comparison(saved)
                run_case(out,"provider-nonzero-"+str(i),buffers,full,expected=status,table_return=status)
            call=next(x for x in SOURCE.splitlines(keepends=True) if x.strip().startswith(b"po_prepared:u64 = call("))
            control_source=changed_source(call,b'  po_prepared:u64 = const() {"value":0}\n')
            buffers,full=comparison(saved)
            run_case(out,"control-skip-provider",buffers,full,source=control_source,control="missing terminal provider")
            for prefix,label in ((b"po_copy_context:u64","context"),(b"po_copy_pending:u64","pending-state")):
                call_line=next(x for x in SOURCE.splitlines(keepends=True) if x.strip().startswith(prefix))
                name=prefix.split(b":")[0]
                control_source=changed_source(call_line,b"  "+name+b':u64 = const() {"value":0}\n')
                buffers,full=comparison(saved)
                run_case(out,"control-omit-"+label,buffers,full,source=control_source,control="complete owners snapshot mismatch")
            clear=next(x for x in SOURCE.splitlines(keepends=True) if b"buffer.fill_range(class_work," in x)
            control_source=changed_source(clear,b"")
            buffers,full=comparison(saved)
            run_case(out,"control-omit-refusal-clear",buffers,full,source=control_source,
                     current=NEG(5),expected=NEG(5),provider=False,control="refusal retained owner snapshot")
            narrow=call.replace(b"po_prepared:u64",b"po_wide:u64")
            narrow+=b'  po_low:u32 = int.cast(po_wide) {"mode":"wrap"}\n'
            narrow+=b'  po_prepared:u64 = int.cast(po_low) {"mode":"wrap"}\n'
            buffers,full=comparison(saved)
            run_case(out,"control-truncate-provider-u64",buffers,full,source=changed_source(call,narrow),
                     expected=1<<32,table_return=1<<32,control="current owners return mismatch")
        completed=True
    except BaseException as error:
        failure=type(error).__name__+": "+str(error);raise
    finally:
        for name,identity in frozen.items():
            assert sha((ROOT/name).read_bytes())==identity["sha256"],"input changed "+name
        dump(out/"report.json",dict(schema="heptakernel.exec-pending-owners-owned-bytes.v1",
            status="PASS" if completed else "FAIL",smoke=args.smoke,verification_error=failure,
            case_count=len(ROWS),fixed_cases=sum(r["control"] is None for r in ROWS),
            weakening_controls=sum(r["control"] is not None for r in ROWS),cases=ROWS,
            complete_inputs=len(frozen),original_instruction_limit=20000000,
            maximum_complete_entry_instructions=max((r["instructions"] for r in ROWS),default=0),
            original_pending_observer_retained=True,extra_prefix_ancestor_checks=True,
            continuous_counter_no_helper_provider_reset=True,complete_ordered_write_replay=True,
            source_sha256=sha(SOURCE),terminal_source_sha256=sha(TABLE_SOURCE),
            new_native_subject_executions=0,new_guest_executions=0,
            physical_allocations=0,physical_releases=0,hardware_publications=0,
            runtime_qualified=False,default_runtime_adopted=False))
        print(json.dumps(dict(status="PASS" if completed else "FAIL",cases=len(ROWS),
            maximum_instructions=max((r["instructions"] for r in ROWS),default=0),error=failure)),flush=True)
if __name__=="__main__":main()
