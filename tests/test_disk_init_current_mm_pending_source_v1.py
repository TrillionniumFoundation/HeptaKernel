#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret the pending constructor and both real ordinary providers over owned bytes.

Positive cases use the same VM, roots, loans, writes, events and current return
from the actual private-admission HIA composition. Only its already-pinned
privileged prepare boundary is modelled. Refusal copies are comparison data,
not additional allocation, handoff or release authorities.
"""
from __future__ import annotations
import argparse,ast,hashlib,importlib.util,json,lzma,struct,sys,traceback
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);sys.modules[name]=result
    spec.loader.exec_module(result);return result
admission=module("pending_original_admission",ROOT/"tests/test_disk_init_exec_joint_path_admit_source_v1.py")
author=module("pending_author",ROOT/"tools/author_disk_init_current_mm_pending_v1.py")
base,model=admission.base,admission.model
U64,NEG,word,put=base.U64,base.NEG,base.word,base.put
sha=lambda raw:hashlib.sha256(raw).hexdigest()
SOURCE=author.SOURCE.read_bytes()
CURRENT_OWNER=(ROOT/"src/disk_init_current_mm_ownership_v1.hepta").read_bytes()
CANDIDATE,STAGING,STATE_BYTES,RECORD=65600,73792,8192,6144
END=STAGING+STATE_BYTES
FIXTURE_TEST_SHA="2a0ae0dcd8413dbb24a85497ba7618326a45350f70648ecdcf0a4afbd41050bf"
RESULTS=[];FIXTURES={};FIXTURE_FUNCTIONS={}

class VM(admission.VM):
    def __init__(self,buffers,pending_source=SOURCE,pending_gate_status=None,pending_owner_status=None):
        super().__init__(buffers,source=admission.SOURCE+pending_source+CURRENT_OWNER)
        self.pending_source=pending_source
        self.pending_active=False;self.pending_entries=0
        self.pending_records=[];self.pending_snapshots={}
        self.pending_gate_status=pending_gate_status
        self.pending_owner_status=pending_owner_status
        self.completed_admission_status=None
        self.pending_counter_boundaries=[]
        self.pending_live_calls=0

    def run(self,name,args):
        if name==author.EXPORT:
            assert not self.pending_active and self.pending_entries==0,"repeated pending entry"
            assert self.phase_active is None,"pending entered during admission phase"
            self.pending_entries+=1
            self.pending_active=True
            identity=[(r,r.storage,r.storage.data,r.storage.loans,r.storage.writes)
                      for r in (self.raw,self.context,self.work)]
            event_identity=(self.provider_calls,self.events,self.phase_ledger)
            count=self.instructions
            completed=False
            try:
                result=base.VM.run(self,name,args)
                completed=True;return result
            finally:
                self.pending_active=False
                assert all(r is s[0] and r.storage is s[1] and r.storage.data is s[2]
                    and r.storage.loans is s[3] and r.storage.writes is s[4]
                    for r,s in zip((self.raw,self.context,self.work),identity,strict=True)),"pending replaced root identity"
                assert self.provider_calls is event_identity[0] and self.events is event_identity[1]
                assert self.phase_ledger is event_identity[2],"pending replaced admission ledger"
                self.pending_counter_boundaries.append(dict(before=count,after=self.instructions,
                    delta=self.instructions-count,completed=completed,counter_reset=False,
                    original_instruction_limit=20000000,
                    same_vm_roots_loans_writes_provider_events=True))
        if self.pending_active:
            if name in (author.BOUND,author.OWNER):
                first=self.instructions
                if name==author.BOUND:
                    status,context,work=args
                    assert status==0
                    assert context.storage is self.context.storage and work.storage is self.work.storage
                    assert (context.start,context.size,context.writable)==(0,122880,False)
                    assert (work.start,work.size,work.writable)==(0,522800,False)
                    assert len(context.storage.loans)==len(work.storage.loans)==1
                    views=(context,work)
                    inject=self.pending_gate_status
                else:
                    pool,claim,state=args
                    assert pool.storage is claim.storage is self.context.storage
                    assert state.storage is self.work.storage
                    assert (pool.start,pool.size,pool.writable)==(40960,12288,False)
                    assert (claim.start,claim.size,claim.writable)==(53312,12288,False)
                    assert (state.start,state.size,state.writable)==(STAGING,8192,False)
                    assert len(pool.storage.loans)==3 and len(state.storage.loans)==1
                    views=(pool,claim,state)
                    inject=self.pending_owner_status
                before=tuple(v.read(0,v.size) for v in views)
                counts=tuple(len(v.storage.writes) for v in views)
                key=str(len(self.pending_records))+"-"+("bound" if name==author.BOUND else "owner")
                for i,raw in enumerate(before):self.pending_snapshots[key+"-arg"+str(i)+".before"]=raw
                actual=base.VM.run(self,name,args)
                after=tuple(v.read(0,v.size) for v in views)
                assert before==after and counts==tuple(len(v.storage.writes) for v in views),"ordinary provider wrote input"
                for i,raw in enumerate(after):self.pending_snapshots[key+"-arg"+str(i)+".after"]=raw
                returned=actual if inject is None else inject
                self.pending_records.append(dict(provider=name,actual_status=actual,returned_status=returned,
                    explicit_return_injection=inject,actual_complete_source_interpreted=True,
                    first_instruction=first,last_instruction=self.instructions,instructions=self.instructions-first,
                    input_views=[dict(root=v.storage.name,start=v.start,bytes=v.size,writable=v.writable,
                       loans=len(v.storage.loans),sha256=sha(raw)) for v,raw in zip(views,before,strict=True)],
                    all_inputs_unchanged=True,clock=model.WRITE_CLOCK))
                return returned
            if name==admission.LIVE_EXPORT:self.pending_live_calls+=1
            # Do not enter admission.VM.phase for this separate complete pending
            # entry. Every recursive helper/provider shares the unchanged counter.
            return base.VM.run(self,name,args)
        if name==admission.author.EXPORT:
            result=super().run(name,args)
            self.completed_admission_status=result
            return result
        return super().run(name,args)

def fixture_functions():
    path=ROOT/"tests/test_disk_init_current_mm_source_v1.py"
    raw=path.read_bytes();assert sha(raw)==FIXTURE_TEST_SHA
    text=raw.decode();tree=ast.parse(text);names={"metadata","geometry","location","allocated","synthetic"}
    selected=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names]
    assert {n.name for n in selected}==names
    for node in selected:
        assert not any(isinstance(x,(ast.Import,ast.ImportFrom,ast.Global,ast.Nonlocal)) for x in ast.walk(node))
        assert not any(isinstance(x,ast.Call) and isinstance(x.func,ast.Name)
            and x.func.id in {"exec","eval","open","__import__"} for x in ast.walk(node))
        segment=ast.get_source_segment(text,node)
        FIXTURE_FUNCTIONS[node.name]=dict(sha256=sha(segment.encode()),source_path=path.relative_to(ROOT).as_posix(),
            complete_original_ast_function=True)
    namespace={"struct":struct,"MASK":U64,"word":word,"words":model.words,"put":put}
    executable=ast.fix_missing_locations(ast.Module(body=selected,type_ignores=[]))
    exec(compile(executable,str(path)+"#pure-fixture-closure","exec"),namespace)
    return namespace

def predict(official):
    result=bytearray(official);choices=[]
    for arena in range(word(official,16)):
        offset=word(official,24+8*arena);count=word(official,offset+8);pa=word(official,offset+16)
        for page in range(count):
            if not (official[offset+64+page//8]>>(page%8))&1:
                choices.append((arena,page,pa+page*4096))
                if len(choices)==8:break
        if len(choices)==8:break
    assert len(choices)==8
    for arena,page,pa in choices:
        offset=word(official,24+8*arena)
        result[offset+64+page//8]|=1<<(page%8)
        put(result,offset+32,word(result,offset+32)-1)
    return bytes(result),choices

def original_roots(kind):
    template,_=base.roots()
    raw=bytes(template[0].storage.data);work=bytes(template[2].storage.data)
    if kind=="saved":
        compressed=(ROOT/"tests/fixtures/runtime105-current-mm-owned-bytes-v1.bin.xz").read_bytes()
        info=json.loads((ROOT/"tests/fixtures/runtime105-current-mm-owned-bytes-v1.json").read_bytes())
        assert len(compressed)==info["window"]["compressed_bytes"]==484
        assert sha(compressed)==info["window"]["compressed_sha256"]
        original=lzma.decompress(compressed)
        assert len(original)==info["window"]["bytes"]==65600
        assert sha(original)==info["window"]["sha256"]
        context=bytearray(original+bytes(122880-len(original)))
    else:
        fn=fixture_functions()
        rows=[(0xc01000,8),(0x1000000,16)] if kind=="two-arenas" else [(0xc01000,24)]
        context=bytearray(fn["synthetic"](rows)+bytes(122880-65600))
        occupied=[set(range(6))]+[set() for _ in rows[1:]]
        if kind=="anonymous":occupied[0].add(6)
        pool,official,_,_=model.fixture(rows,occupied,tail=0x5a if kind=="nonzero-tail" else 0)
        context[40960:53248]=pool;context[4096:8192]=official
        if kind=="anonymous":
            pa=rows[0][0]+6*4096
            for at,value in [(8208,2),(8224,pa),(272,2),(280,1),(304,1),(312,17),
                             (320,0x40200000),(328,9),(336,0),(344,1),(352,1),
                             (36864,pa|(1<<63)|7)]:put(context,at,value)
    for at,value in [(79112,9),(79120,1),(79128,2)]:put(context,at,value)
    assert context[10240:10752]==bytes(512)
    official=bytes(context[4096:8192]);after,choices=predict(official)
    buffers=[model.root(raw,"raw",False),model.root(context,"context",True),model.root(work,"workspace",True)]
    return buffers,dict(pool=bytes(context[40960:53248]),official=official,after=after,choices=choices)

def expected_state(context,work):
    state=bytearray(context[4096:12288]);record=bytearray(512)
    record[:128]=model.words(author.MM_MAGIC,1,1,4096,8,6,2,4,word(context,8208)+1,
        word(context,32),word(context,40),word(context,48),word(work,176),word(work,184),0,0)
    record[128:256]=work[128:256]
    state[6144:6656]=record
    return bytes(state)

def make_snapshot(buffers):
    return tuple(bytes(r.storage.data) for r in buffers)

def write_roots(dest,buffers,snapshot,suffix):
    for root,raw in zip(buffers,snapshot,strict=True):(dest/(root.storage.name+"."+suffix)).write_bytes(raw)

def invoke_pending(vm,buffers,current):
    context=buffers[1].borrow(0,buffers[1].size,False)
    try:result=vm.run(author.EXPORT,[current,context,buffers[2]])
    except BaseException:
        if not any(context.loan in v.ancestors for v in context.storage.loans.values()):context.end()
        raise
    context.end();return result

def verify(vm,buffers,before,status,expected,check,counts,gate_expected,owner_expected):
    assert not any(r.storage.loans for r in buffers),"unended pending loan"
    assert len(vm.provider_calls)==counts["pmm"],"pending performed PMM operation"
    assert len(vm.phase_ledger)==counts["phases"],"pending reset provider budget through admission phase"
    for i in (0,1):
        assert bytes(buffers[i].storage.data)==before[i],"pending wrote readonly source"
        assert len(buffers[i].storage.writes)==counts["writes"][i],"pending source write event"
    work=bytes(buffers[2].storage.data)
    assert work[:CANDIDATE]==before[2][:CANDIDATE] and work[END:]==before[2][END:],"write outside pending output"
    writes=buffers[2].storage.writes[counts["writes"][2]:]
    assert all(CANDIDATE<=at and at+size<=END for at,size,_,_ in writes),"write event outside pending output"
    bound=[r for r in vm.pending_records if r["provider"]==author.BOUND]
    owner=[r for r in vm.pending_records if r["provider"]==author.OWNER]
    if gate_expected:assert len(bound)==1,"missing complete bound provider"
    else:assert not bound,"unexpected full bound provider"
    if owner_expected:assert len(owner)==1,"missing current owner provider"
    else:assert not owner,"unexpected current owner provider"
    assert len(vm.pending_counter_boundaries)==1
    budget=vm.pending_counter_boundaries[0]
    assert budget["completed"] and budget["counter_reset"] is False and budget["after"]<20000000
    if expected is None:
        assert vm.pending_records and vm.pending_records[-1]["returned_status"]!=0,"expected provider refusal"
        expected=vm.pending_records[-1]["returned_status"]
    assert status==expected,"current pending return mismatch"
    if check=="shape":
        assert before==make_snapshot(buffers),"invalid extent wrote payload"
        assert counts["writes"]==[len(r.storage.writes) for r in buffers]
        assert counts["reads"]==[r.storage.reads for r in buffers],"invalid extent read payload"
    elif status:
        assert work[CANDIDATE:END]==bytes(16384),"failure retained candidate/staging bytes"
    else:
        wanted=expected_state(before[1],before[2])
        assert work[CANDIDATE:STAGING]==wanted,"candidate state mismatch"
        assert work[STAGING:END]==bytes(8192),"successful staging not zero"
        assert len(writes)>=8 and [row[0] for row in writes[-8:]]==list(range(CANDIDATE+RECORD,CANDIDATE+RECORD+8)),"candidate magic was not last"
        assert bytes.fromhex("".join(row[2] for row in writes[-8:]))==model.words(author.MM_MAGIC)
        assert bound[0]["actual_status"]==owner[0]["actual_status"]==0
        assert word(work,CANDIDATE+RECORD+64)==word(before[1],8208)+1
        assert work[CANDIDATE+4096:CANDIDATE+4640]==before[1][8192:8736],"book snapshot altered"
        assert work[CANDIDATE:CANDIDATE+4096]==before[1][4096:8192],"official PMM snapshot altered"

def run_case(out,label,buffers,vm=None,current=0,expected=0,check="success",
             gate_expected=True,owner_expected=True,control=None,pending_source=SOURCE,
             pending_gate_status=None,pending_owner_status=None,fixture_name=None):
    if vm is None:
        model.WRITE_CLOCK=0
        vm=VM(buffers,pending_source,pending_gate_status,pending_owner_status)
    else:
        assert current==vm.completed_admission_status==0,"positive did not consume current admission return"
        assert vm.pending_source==pending_source
    assert not any(r.storage.loans for r in buffers)
    dest=out/label;dest.mkdir()
    before=make_snapshot(buffers);write_roots(dest,buffers,before,"before")
    counts=dict(writes=[len(r.storage.writes) for r in buffers],reads=[r.storage.reads for r in buffers],
                pmm=len(vm.provider_calls),phases=len(vm.phase_ledger),instructions=vm.instructions)
    status=None;failure=None;detected=False
    try:
        status=invoke_pending(vm,buffers,current)
        verify(vm,buffers,before,status,expected,check,counts,gate_expected,owner_expected)
        if control:raise RuntimeError("Weakening control was not detected")
    except AssertionError as error:
        failure=str(error)
        if control:
            assert failure==control,(failure,control)
            detected=True
        else:raise
    except BaseException as error:
        failure=type(error).__name__+": "+str(error);raise
    finally:
        write_roots(dest,buffers,make_snapshot(buffers),"after")
        for name,raw in vm.pending_snapshots.items():(dest/name).write_bytes(raw)
        record=dict(label=label,check=check,status=status,expected=expected,current_status_argument=current,
            source_sha256=sha(pending_source),source_control=control,control_detected=detected,
            verification_error=failure,fixture=fixture_name,
            same_vm_actual_admission_return=vm.completed_admission_status,
            provenance=("same actual admission VM/roots/current return" if vm.completed_admission_status is not None
                        else "isolated comparison bytes copied from a verified producer fixture; no new authority"),
            original_admission_phase_ledger=vm.phase_ledger,
            pending_instruction_counter=vm.pending_counter_boundaries,
            original_instruction_limit=20000000,helper_or_provider_counter_resets=0,
            pending_providers=vm.pending_records,pending_live_calls=vm.pending_live_calls,
            pending_pmm_calls=vm.provider_calls[counts["pmm"]:],
            candidate_range=[CANDIDATE,STAGING],staging_range=[STAGING,END],
            roots=[dict(name=r.storage.name,bytes=r.size,before_sha256=sha(raw),
                after_sha256=sha(bytes(r.storage.data)),reads=r.storage.reads-counts["reads"][i],
                ordered_writes=r.storage.writes[counts["writes"][i]:],
                remaining_loans=len(r.storage.loans))
                for i,(r,raw) in enumerate(zip(buffers,before,strict=True))],
            new_native_subject_executions=0,new_guest_executions=0,physical_operations=0,
            runtime_qualified=False,default_runtime_adopted=False)
        (dest/"trace.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
        if pending_source!=SOURCE:(dest/"source-control.hepta").write_bytes(pending_source)
        if failure:(dest/"verification-error.txt").write_text(failure+"\n")
    row=dict(label=label,status=status,expected=expected,source_control=control is not None,
        control_detected=detected,pending_instructions=vm.instructions-counts["instructions"],
        pending_bound_calls=sum(r["provider"]==author.BOUND for r in vm.pending_records),
        pending_owner_calls=sum(r["provider"]==author.OWNER for r in vm.pending_records),
        pending_pmm_calls=len(vm.provider_calls)-counts["pmm"],
        same_vm_current_return=vm.completed_admission_status is not None)
    RESULTS.append(row);print(json.dumps(row,sort_keys=True),flush=True)
    return buffers

def produce(out,kind):
    buffers,origin=original_roots(kind)
    assert all(not r.storage.loans for r in buffers)
    model.WRITE_CLOCK=0
    before=make_snapshot(buffers);vm=VM(buffers)
    dest=out/("producer-"+kind);dest.mkdir()
    write_roots(dest,buffers,before,"before")
    status=None;failure=None
    try:
        status=vm.run(admission.author.EXPORT,buffers)
        admission.verify(vm,buffers,before,origin,status,0,"success",{})
        assert vm.instructions<4096 and vm.completed_admission_status==status==0
        # Independent old output bytes, not an extra allocation/receipt. Setup
        # writes are retained separately from all pending HIA writes.
        buffers[2].write(CANDIDATE,bytes([0xa5])*16384)
        buffers[2].write(CANDIDATE+RECORD,model.words(author.MM_MAGIC))
    except BaseException as error:
        failure=repr(error);raise
    finally:
        write_roots(dest,buffers,make_snapshot(buffers),"after")
        for name,raw in vm.snapshots.items():(dest/name).write_bytes(raw)
        record=dict(kind=kind,status=status,verification_error=failure,
            original_phase_ledger=vm.phase_ledger,wrapper_instructions=vm.instructions,
            instruction_total=vm.instruction_total(),
            actual_original_pmm_calls=vm.provider_calls,actual_shadow_calls=vm.shadow_calls,
            actual_bound_calls=vm.gate_records,original_events=vm.events,admission_events=vm.admission_events,
            roots=[dict(name=r.storage.name,bytes=r.size,reads=r.storage.reads,
                        ordered_writes=r.storage.writes,remaining_loans=len(r.storage.loans)) for r in buffers],
            setup_output_poison_range=[CANDIDATE,END],current_return_used_without_substitution=status,
            actual_privileged_prepare_executed=False,
            prepare_scope="Pinned original current-root synthetic packet boundary model",
            new_native_subject_executions=0,new_guest_executions=0,physical_operations=0)
        (dest/"trace.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
        (dest/"independent-expected-pmm-after").write_bytes(origin["after"])
        (dest/"independent-frame-choices.json").write_text(json.dumps(origin["choices"])+"\n")
    FIXTURES[kind]=make_snapshot(buffers)
    return buffers,vm

def copied(kind="saved",context_delta=0,work_delta=0):
    raw,context,work=FIXTURES[kind]
    def resize(data,delta):return data[:len(data)+delta] if delta<0 else data+bytes(delta)
    return [model.root(raw,"raw",False),model.root(resize(context,context_delta),"context",True),
            model.root(resize(work,work_delta),"workspace",True)]

def mutate(buffers,root_name,offset,raw,coherent=False):
    # Deliberate fixture mutation before entry. No root/loan or write history is
    # replaced while source interpretation is in progress.
    assert all(not r.storage.loans and not r.storage.writes for r in buffers)
    index={"context":1,"workspace":2}[root_name]
    buffers[index].storage.data[offset:offset+len(raw)]=raw
    if coherent:
        assert root_name=="context"
        for at in (132096+144320,132096+267200):
            buffers[2].storage.data[at+offset:at+offset+len(raw)]=raw
    return buffers

def freeze_inputs(out):
    explicit=[
        "tests/test_disk_init_current_mm_pending_source_v1.py",
        "tools/author_disk_init_current_mm_pending_v1.py",
        "src/disk_init_current_mm_pending_v1.hepta",
        "compatibility/disk-init-current-mm-pending-v1-abi.json",
        "src/disk_init_current_mm_ownership_v1.hepta",
        "tests/test_disk_init_current_mm_source_v1.py",
        "tests/fixtures/runtime105-current-mm-owned-bytes-v1.json",
        "tests/fixtures/runtime105-current-mm-owned-bytes-v1.bin.xz",
        "tests/test_disk_init_exec_joint_path_admit_source_v1.py",
        "tools/author_disk_init_exec_joint_path_admit_v1.py",
        "src/disk_init_exec_joint_path_admit_v1.hepta",
        "compatibility/disk-init-exec-joint-path-admit-v1-abi.json",
        "tests/test_disk_init_exec_joint_path_reserve_source_v1.py",
        "tools/author_disk_init_exec_joint_path_reserve_v1.py",
        "src/disk_init_exec_joint_path_reserve_v1.hepta",
        "compatibility/disk-init-exec-joint-path-reserve-v1-abi.json",
        "tests/test_disk_init_exec_joint_frames_source_v1.py",
        "tools/author_disk_init_exec_joint_frames_v1.py",
        "src/disk_init_exec_joint_frames_v1.hepta",
        "tools/author_disk_init_exec_joint_bind_v1.py",
        "src/disk_init_exec_joint_bind_v1.hepta",
        "src/disk_init_exec_shadow_tables_v1.hepta",
        "src/disk_init_exec_joint_bound_context_v1.hepta",
        "compatibility/disk-init-exec-joint-bound-context-v1-abi.json",
        "src/disk_init_exec_joint_live_context_v1.hepta",
        "compatibility/disk-init-exec-joint-live-context-v1-abi.json",
        "src/pmm_multi_arena.hepta"]
    frozen={}
    for name in explicit:
        raw=(ROOT/name).read_bytes();target=out/"inputs"/name
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        frozen[name]=dict(bytes=len(raw),sha256=sha(raw))
    (out/"source-inputs.json").write_text(json.dumps(frozen,indent=2,sort_keys=True)+"\n")
    return frozen

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--smoke",action="store_true")
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    frozen=freeze_inputs(out)
    generated,abi=author.compose()
    assert generated==SOURCE and abi==author.ABI.read_bytes()
    for name,want in {
        "tests/test_disk_init_exec_joint_path_admit_source_v1.py":"5d3736665b85eea41c1ba8fdada06b4063462d43f52bea8792aa48b4d77009b6",
        "tests/test_disk_init_exec_joint_path_reserve_source_v1.py":"23ca42a09b3f1b23aaf8f765adc077ed659850c46eaf50a11cdbd7776597c8d5",
        "tests/test_disk_init_exec_joint_frames_source_v1.py":"08de68c3b52cf4bfa0e040634b815e7a667270c014b48c61037265bba43a4796",
    }.items():
        assert sha((ROOT/name).read_bytes())==want,name
    completed=False;failure=None
    try:
        buffers,vm=produce(out,"saved")
        run_case(out,"same-allocation-saved-first-exec",buffers,vm=vm,current=vm.completed_admission_status,fixture_name="producer-saved")
        if not args.smoke:
            for kind in ("two-arenas","anonymous","nonzero-tail"):
                buffers,vm=produce(out,kind)
                run_case(out,"same-allocation-"+kind,buffers,vm=vm,current=vm.completed_admission_status,
                    expected=None if kind=="nonzero-tail" else 0,fixture_name="producer-"+kind)
            for target in ("context","workspace"):
                for delta in (-1,1):
                    buffers=copied(context_delta=delta if target=="context" else 0,work_delta=delta if target=="workspace" else 0)
                    run_case(out,"invalid-"+target+"-"+str(delta),buffers,expected=NEG(22),check="shape",
                             gate_expected=False,owner_expected=False,fixture_name="producer-saved")
            for index,status in enumerate((1,1<<32,NEG(5),NEG(0x100000005),U64)):
                run_case(out,"current-status-"+str(index),copied(),current=status,expected=status,check="failure",
                    gate_expected=False,owner_expected=False,fixture_name="producer-saved")
            for label,root,offset in (
                    ("changed-current-context","context",16),
                    ("changed-official-tail","context",8191),
                    ("damaged-current-packet","workspace",132096),
                    ("handed-off-lease","workspace",96)):
                buffers=copied();old=buffers[1 if root=="context" else 2].storage.data[offset]
                mutate(buffers,root,offset,bytes([old^1]))
                run_case(out,label,buffers,expected=None,check="failure",owner_expected=False,fixture_name="producer-saved")
            for label,offset,payload,status in (
                    ("wrong-old-config-magic",0,b"HKVMC002",NEG(22)),
                    ("wrong-old-config-version",8,model.words(2),NEG(22)),
                    ("occupied-old-current-mm-record",10240,b"X",NEG(16)),
                    ("book-generation-zero",8208,model.words(0),NEG(22)),
                    ("book-generation-max-minus-one",8208,model.words(U64-1),NEG(22)),
                    ("book-generation-max",8208,model.words(U64),NEG(22))):
                buffers=mutate(copied(),"context",offset,payload,True)
                run_case(out,label,buffers,expected=status,check="failure",owner_expected=False,fixture_name="producer-saved")
            for label,offset,payload in (
                    ("owner-rejects-boot-claim",53312,b"X"),
                    ("owner-rejects-book-header",8192,b"X"),
                    ("owner-rejects-table-topology",40,model.words(0)),
                    ("owner-rejects-anonymous-current-overlap",8224,model.words(word(FIXTURES["saved"][2],128)))):
                buffers=mutate(copied(),"context",offset,payload,True)
                run_case(out,label,buffers,expected=None,check="failure",fixture_name="producer-saved")
            for provider in ("gate","owner"):
                for label,status in (("positive-high32",1<<32),("negative-wide",NEG(0x100000005))):
                    kwargs={"pending_"+provider+"_status":status}
                    run_case(out,provider+"-status-"+label,copied(),expected=status,check="failure",
                        owner_expected=provider=="owner",fixture_name="producer-saved",**kwargs)
            gate_line=b'  cmp_v18:u64 = call(status2,context2,cmp_v17) {"function":"native_disk_init_exec_joint_bound_context_v1"}\n'
            assert SOURCE.count(gate_line)==1
            control_source=SOURCE.replace(gate_line,b'  cmp_v18:u64 = const() {"value":0}\n',1)
            buffers=mutate(copied(),"workspace",132096,b"X")
            run_case(out,"control-skip-complete-bound",buffers,expected=None,check="failure",
                pending_source=control_source,control="missing complete bound provider",fixture_name="producer-saved")
            owner_line=b'  cmp_v64:u64 = call(cmp_v57,cmp_v60,cmp_v63) {"function":"native_disk_init_current_mm_ownership_v1"}\n'
            assert SOURCE.count(owner_line)==1
            control_source=SOURCE.replace(owner_line,b'  cmp_v64:u64 = const() {"value":0}\n',1)
            buffers=mutate(copied(),"context",53312,b"X",True)
            run_case(out,"control-skip-current-owner",buffers,expected=None,check="failure",
                pending_source=control_source,control="missing current owner provider",fixture_name="producer-saved")
            fail_clear=b"  _ = buffer.fill_range(failed_work,cmp_v88,cmp_v89,cmp_v90)\n"
            assert SOURCE.count(fail_clear)==1
            control_source=SOURCE.replace(fail_clear,b"",1)
            run_case(out,"control-omit-failure-clear",copied(),expected=NEG(5),check="failure",
                pending_source=control_source,pending_owner_status=NEG(5),
                control="failure retained candidate/staging bytes",fixture_name="producer-saved")
            stage_clear=b"  _ = buffer.fill_range(work8,cmp_v81,cmp_v82,cmp_v83)\n"
            ready=b'  cmp_v86:u64 = call(work8,cmp_v84,cmp_v85) {"function":"cmp_write"}\n'
            assert SOURCE.count(stage_clear)==SOURCE.count(ready)==1
            control_source=SOURCE.replace(stage_clear,b"",1).replace(ready,ready+stage_clear,1)
            run_case(out,"control-candidate-magic-not-last",copied(),pending_source=control_source,
                control="candidate magic was not last",fixture_name="producer-saved")
        completed=True
    except BaseException as error:
        failure=type(error).__name__+": "+str(error);raise
    finally:
        for name,identity in frozen.items():
            assert sha((ROOT/name).read_bytes())==identity["sha256"],"input changed "+name
        (out/"fixture-functions.json").write_text(json.dumps(FIXTURE_FUNCTIONS,indent=2,sort_keys=True)+"\n")
        report=dict(schema="heptakernel.current-mm-pending-source-data.v1",status="PASS" if completed else "FAIL",
            smoke=args.smoke,verification_error=failure,cases=RESULTS,case_count=len(RESULTS),
            fixed_cases=sum(not r["source_control"] for r in RESULTS),
            weakening_controls=sum(r["source_control"] for r in RESULTS),
            same_vm_positive_and_provider_refusal_fixtures=len(FIXTURES),
            complete_input_readback=True,explicit_source_input_count=len(frozen),
            source_sha256=sha(SOURCE),original_owner_sha256=sha(CURRENT_OWNER),
            original_interpreter_sha256=frozen["tests/test_disk_init_exec_joint_frames_source_v1.py"]["sha256"],
            original_instruction_limit=20000000,pending_helper_or_provider_resets=0,
            old_admission_budget_scope="Original three unique entry phases, each 20M, plus wrapper4096; unchanged",
            new_pending_budget_scope="One complete pending entry including both providers, original counter unchanged",
            all_pending_provider_calls=sum(r["pending_bound_calls"]+r["pending_owner_calls"] for r in RESULTS),
            pending_pmm_calls=sum(r["pending_pmm_calls"] for r in RESULTS),
            candidate_installs_into_live_context=0,new_native_subject_executions=0,new_guest_executions=0,
            physical_allocations=0,physical_releases=0,hardware_publications=0,runtime_qualified=False,
            default_runtime_adopted=False,source_qualification_scope="Owned-byte functional semantics only")
        (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({k:v for k,v in report.items() if k!="cases"},sort_keys=True),flush=True)

if __name__=="__main__":main()
