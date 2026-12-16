#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary initial-heap state calls and unchanged plan/finish composition.

All address values are integers in allocated records. No privileged entry,
executable-image mutation, trampoline, fault probe, brk syscall or guest runs.
"""
from __future__ import annotations
import argparse,ctypes as C,gzip,hashlib,json,secrets,struct,sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Heap initialization qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_brk_init_build_support as native
import disk_init_brk_plan_build_support as plan_native
import test_disk_init_brk_plan as plan_model
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
PAGE=4096
BASE=0x40008000
END=BASE+64*PAGE
RANGES=struct.pack('<4Q',0x40000000,0x40001000,0x40004000,0x40008000)
MAGIC=int.from_bytes(b'HIABRK01','little')
GUARD=64
SIZES={'init':(32,64),'plan':(64,128),'finish':(64,128)}


def initial_state(raw,limit):
    """Independent unbounded-integer reference over the admitted range record."""
    values=struct.unpack('<4Q',raw)
    assert values==(0x40000000,0x40001000,0x40004000,0x40008000)
    high=max(values[1::2])
    initial=((high+PAGE-1)//PAGE)*PAGE
    arena_end=initial+64*PAGE
    assert initial==BASE and arena_end==END
    assert initial<=limit<=arena_end
    return struct.pack('<8Q',MAGIC,1,1,initial,initial,limit,initial,arena_end)


def prediction(role,before,lengths,scalar):
    assert role in SIZES and 0<=scalar<=MASK
    assert len(before)==len(lengths)==2
    assert all(len(raw)>=size and 0<=length<=len(raw)
        for raw,size,length in zip(before,SIZES[role],lengths,strict=True))
    if role!='init':
        return plan_model.prediction(role,before,lengths,scalar)
    after=list(map(bytes,before))
    if tuple(lengths)!=SIZES['init']:
        return MASK-21,after
    if before[0][:32]!=RANGES or not BASE<=scalar<=END:
        return MASK-4,after
    after[1]=initial_state(before[0][:32],scalar)+before[1][64:]
    assert plan_model.state_valid(after[1][:64])
    return 0,after


class Root:
    def __init__(self,raw):
        content=self.guarded(raw)
        self.owner=C.create_string_buffer(content,len(content))
        self.pointer=C.addressof(self.owner)+GUARD
        self.size=len(raw)
    @staticmethod
    def guarded(raw):
        return b'\x39'*GUARD+bytes(raw)+b'\xa6'*GUARD
    def read(self):
        raw=self.owner.raw
        assert len(raw)==self.size+2*GUARD
        assert raw[:GUARD]==b'\x39'*GUARD and raw[-GUARD:]==b'\xa6'*GUARD
        return raw[GUARD:-GUARD]


def dirty(seed,name,size):
    return hashlib.shake_256(seed+name.encode()).digest(size)


def item(seed,name,role,before,scalar,*,lengths=None,groups=(None,None),category):
    lengths=tuple(lengths or SIZES[role])
    padded=[]
    for index,(raw,size,length) in enumerate(zip(before,SIZES[role],lengths,strict=True)):
        allocation=max(size,length)
        assert len(raw)>=size and len(raw)<=allocation
        padded.append(bytes(raw)+dirty(seed,name+f'-tail-{index}',allocation-len(raw)))
    return dict(id=name,role=role,category=category,lengths=lengths,scalar=scalar,
        before=padded,groups=tuple(groups))


def init_case(seed,name,limit,*,ranges=RANGES,lengths=None,category='limits',groups=(None,None),state=None):
    if state is None:
        state=(bytes(value^255 for value in initial_state(RANGES,limit))
            if BASE<=limit<=END else dirty(seed,name+'-state',64))
    return item(seed,name,'init',[ranges,state],limit,lengths=lengths,category=category,groups=groups)


def cases(seed):
    rows=[]
    limits={BASE+page*PAGE+delta for page in range(65) for delta in (-1,0,1)
        if BASE<=BASE+page*PAGE+delta<=END}
    assert len(limits)==193
    for limit in sorted(limits):
        rows.append(init_case(seed,f'ceiling-{limit}',limit,category='admitted-byte-ceiling'))
    bad_limits={0,1,PAGE,BASE-1,END+1,1<<32,1<<63,MASK}
    bad_limits|={BASE^(1<<bit) for bit in range(64)}
    bad_limits={limit for limit in bad_limits if not BASE<=limit<=END}
    for limit in sorted(bad_limits):
        rows.append(init_case(seed,f'refused-ceiling-{limit}',limit,category='full-width-ceiling-refusal'))
    for bit in range(256):
        record=bytearray(RANGES);record[bit//8]^=1<<(bit%8)
        rows.append(init_case(seed,f'range-bit-{bit}',END,ranges=bytes(record),category='ordinary-range-record-refusal'))
    for name,values in (
        ('zero',(0,0,0,0)),('reordered',(0x40004000,BASE,0x40000000,0x40001000)),
        ('empty-code',(0x40000000,0x40000000,0x40004000,BASE)),
        ('empty-data',(0x40000000,0x40001000,0x40004000,0x40004000)),
        ('overlap',(0x40000000,0x40005000,0x40004000,BASE)),
        ('wrapped-end',(0x40000000,0x40001000,MASK,0)),
        ('old-anon-window',(0x40000000,0x40001000,0x40200000,0x40240000)),
    ):
        rows.append(init_case(seed,'profile-'+name,END,ranges=struct.pack('<4Q',*values),category='ordinary-profile-refusal'))
    shapes=[]
    for index,size in enumerate(SIZES['init']):
        for length in (0,1,size-1,size+1,size+8):
            selected=list(SIZES['init']);selected[index]=length;shapes.append(tuple(selected))
    shapes.extend(((0,0),(31,63),(33,65)))
    assert len(shapes)==len(set(shapes))==13
    for index,lengths in enumerate(shapes):
        rows.append(init_case(seed,f'shape-{index}',END,lengths=lengths,category='allocated-shape-refusal'))
    for index,(limit,lengths,ranges) in enumerate(((END+1,(32,64),RANGES),
        (END,(32,63),RANGES),(END,(32,64),bytes(32)))):
        state=dirty(seed,f'retry-{index}',64);group=f'retry-{index}/state'
        rows.append(init_case(seed,f'retry-{index}-refusal',limit,lengths=lengths,ranges=ranges,
            state=state,groups=(None,group),category='refusal-then-initialize'))
        rows.append(init_case(seed,f'retry-{index}-admitted',END,state=state,
            groups=(None,group),category='refusal-then-initialize'))
    for index,limit in enumerate((BASE,BASE+1,BASE+PAGE,BASE+PAGE+1,END-1,END)):
        state_group=f'composition-{index}/state';ranges_group=f'composition-{index}/ranges'
        init=init_case(seed,f'composition-{index}-init',limit,groups=(ranges_group,state_group),
            category='original-plan-finish-composition')
        rows.append(init);_,initialized=prediction('init',init['before'],init['lengths'],limit)
        state=initialized[1]
        requests=(0,BASE-1,BASE,min(BASE+1,limit),min(BASE+PAGE+7,limit),limit,
            min(BASE+17,limit),BASE,limit+1,MASK)
        for request_index,request in enumerate(requests):
            label=f'composition-{index}-request-{request_index}';plan_group=label+'/plan'
            plan=item(seed,label+'-plan','plan',[state,dirty(seed,label+'-empty-plan',128)],request,
                groups=(state_group,plan_group),category='original-plan-finish-composition')
            rows.append(plan);_,planned=prediction('plan',plan['before'],plan['lengths'],request)
            for outcome in (1,1<<32,MASK,0):
                finish=item(seed,label+f'-finish-{outcome}','finish',[state,planned[1]],outcome,
                    groups=(state_group,plan_group),category='original-plan-finish-composition')
                rows.append(finish);_,completed=prediction('finish',finish['before'],finish['lengths'],outcome)
                state=completed[0]
    assert len(rows)==len({row['id'] for row in rows})
    return rows


def metadata(row):
    return {key:([raw.hex() for raw in value] if key=='before' else value)
        for key,value in row.items()}


def load_exports(path,exports):
    path=Path(path);library=C.CDLL(str(path));functions={};bases=set()
    parsed=elf(path.read_bytes());section=parsed['sections']['.text'];before=identity(path)
    for role,name in exports.items():
        function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64]
        function.restype=C.c_uint64;functions[role]=function
        bases.add(C.cast(function,C.c_void_p).value-parsed['symbols'][name]['value'])
    assert len(bases)==1
    base=bases.pop()
    def reread():
        assert identity(path)==before
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,functions,reread


def source_paths():
    return sorted({Path(__file__).resolve(),Path(plan_model.__file__).resolve(),
        ROOT/'tools/hia_object_snapshot.py',*native.source_paths(),*plan_native.source_paths()})


def replay(output):
    output=Path(output);seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    expected=cases(seed)
    inventory=json.loads((output/'case-inventory.json').read_bytes())
    assert inventory==json.loads(json.dumps([metadata(row) for row in expected]))
    journal=[json.loads(line) for line in (output/'attempts.jsonl').read_text().splitlines()]
    with gzip.open(output/'calls.jsonl.gz','rt',encoding='utf-8') as stream:
        trace=[json.loads(line) for line in stream]
    assert len(trace)==len(expected) and len(journal)==2*len(trace)
    groups={};roles=Counter();categories=Counter();statuses=Counter();decisions=Counter()
    payload_bytes=guard_bytes=logical_changes=0
    for index,(row,entry) in enumerate(zip(expected,trace,strict=True)):
        assert entry['metadata']==inventory[index] and entry['normal_return'] is True
        assert journal[2*index]==dict(stage='before_call',index=index,id=row['id'],role=row['role'])
        assert journal[2*index+1]==dict(stage='returned',index=index,id=row['id'],role=row['role'],result=entry['result'])
        before=list(map(bytes.fromhex,entry['before_guarded_hex']))
        after=list(map(bytes.fromhex,entry['after_guarded_hex']))
        assert before==list(map(Root.guarded,row['before']))
        expected_result,wanted=prediction(row['role'],row['before'],row['lengths'],row['scalar'])
        assert entry['result']==expected_result
        assert after==list(map(Root.guarded,wanted))
        for group,old,new in zip(row['groups'],before,after,strict=True):
            if group is not None:
                if group in groups:assert groups[group]==old
                groups[group]=new
        if row['role']=='init':
            assert wanted[0]==row['before'][0]
            statuses['success' if expected_result==0 else 'shape_refused' if expected_result==MASK-21 else 'profile_or_limit_refused']+=1
            if expected_result!=0:assert wanted==row['before']
            else:assert plan_model.state_valid(wanted[1][:64]) and plan_model.word(wanted[1],16)==1
        elif row['role']=='plan':
            assert wanted[0]==row['before'][0]
            decisions[('query','same_page','grow','shrink','refused')[plan_model.word(wanted[1],24)]]+=1
        else:
            assert wanted[1]==row['before'][1]
            if row['scalar']!=0:assert wanted==row['before']
            if wanted[0]!=row['before'][0]:logical_changes+=1
        roles[row['role']]+=1;categories[row['category']]+=1
        payload_bytes+=sum(map(len,wanted));guard_bytes+=4*GUARD
    assert set(decisions)=={'query','same_page','grow','shrink','refused'}
    assert roles['init']+roles['plan']+roles['finish']==len(trace)
    return dict(normal_return_calls=len(trace),entry_calls=dict(sorted(roles.items())),
        categories=dict(sorted(categories.items())),initializer_statuses=dict(sorted(statuses.items())),
        composed_plan_decisions=dict(sorted(decisions.items())),logical_finish_changes=logical_changes,
        same_allocation_groups=len(groups),complete_payload_bytes_compared=payload_bytes,
        complete_guard_bytes_compared=guard_bytes,exact_case_inventory_replayed=True,
        full_payload_and_guard_preservation_replayed=True,complete_attempt_return_journal_replayed=True,
        native_calls_added=0,physical_backend_calls_added=0,guest_executions_added=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--plan-native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-brk-init-host.v1',status='FAIL',output=str(output),
        runtime_qualified=False,range_provenance_authenticated=False,virtual_arena_reserved=False,
        physical_ownership_qualified=False,physical_commit_qualified=False,syscall_12_qualified=False,
        full_runtime_stack_qualified=False,linux_brk_calls=0,physical_backend_calls=0,
        privileged_host_executions=0,guest_executions=0,deliberate_memory_faults=0,
        invalid_memory_probes=0,protected_memory_probes=0,machine_code_mutations=0,
        compiled_source_controls=0,backend_outcome_is_a_commit_receipt=False,
        full_linux_acceptance='HOLD',attempted_calls=0,normal_return_calls=0)
    try:
        assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
        built=native.verify(json.loads(args.native_report.read_bytes()))
        planned=plan_native.verify(json.loads(args.plan_native_report.read_bytes()))
        assert built['binding']['retained_plan_source']==planned['binding']['source']
        report['native_report']=identity(args.native_report.resolve())
        report['plan_native_report']=identity(args.plan_native_report.resolve())
        source_inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in source_inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            payload=(ROOT/name).read_bytes();assert sha(payload)==row['sha256'];target.write_bytes(payload)
        report['source_inputs']=source_inputs
        report['python']=identity(Path(sys.executable).resolve())
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed);rows=cases(seed)
        native.write_json(output/'case-inventory.json',[metadata(row) for row in rows])
        init_library,init_functions,read_init=load_exports(built['shared_library']['path'],{'init':native.EXPORT})
        plan_library,plan_functions,read_plan=load_exports(planned['shared_library']['path'],
            dict(zip(('plan','finish'),plan_native.EXPORTS,strict=True)))
        functions={**init_functions,**plan_functions};groups={}
        with gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8',compresslevel=6) as trace,\
                (output/'attempts.jsonl').open('w') as journal:
            for index,row in enumerate(rows):
                roots=[]
                for group,raw in zip(row['groups'],row['before'],strict=True):
                    root=groups.get(group) if group is not None else None
                    if root is None:
                        root=Root(raw)
                        if group is not None:groups[group]=root
                    assert root.read()==raw;roots.append(root)
                left,right=roots
                assert left.pointer+left.size+GUARD<=right.pointer-GUARD or right.pointer+right.size+GUARD<=left.pointer-GUARD
                old=[root.owner.raw for root in roots]
                journal.write(json.dumps(dict(stage='before_call',index=index,id=row['id'],role=row['role']))+'\n');journal.flush()
                report['attempted_calls']+=1
                result=int(functions[row['role']](left.pointer,row['lengths'][0],right.pointer,row['lengths'][1],row['scalar']))
                report['normal_return_calls']+=1
                journal.write(json.dumps(dict(stage='returned',index=index,id=row['id'],role=row['role'],result=result))+'\n');journal.flush()
                expected,wanted=prediction(row['role'],row['before'],row['lengths'],row['scalar'])
                after=[root.owner.raw for root in roots]
                trace.write(json.dumps(dict(metadata=metadata(row),normal_return=True,result=result,
                    before_guarded_hex=[raw.hex() for raw in old],after_guarded_hex=[raw.hex() for raw in after]),sort_keys=True)+'\n')
                assert result==expected,(row['id'],result,expected)
                assert [root.read() for root in roots]==wanted,row['id']
        read_init();read_plan()
        native.verify(built);plan_native.verify(planned)
        for name,row in source_inputs.items():
            assert identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        report['replay']=replay(output)
        assert report['attempted_calls']==report['normal_return_calls']==report['replay']['normal_return_calls']
        report['native_text_binding']=native.text_binding(built['caller'],built['shared_library']['path'])
        report['plan_text_binding']=plan_native.text_binding(planned['caller'],planned['shared_library']['path'])
        report['original_component_objects']=2
        report['source_input_count']=len(source_inputs)
        report['artifacts']={name:identity(output/name) for name in ('seed.bin','case-inventory.json','attempts.jsonl','calls.jsonl.gz')}
        report['status']='PASS'
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        native.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],normal_return_calls=report['normal_return_calls'],
        entry_calls=report['replay']['entry_calls'],source_inputs=report['source_input_count'],
        runtime_qualified=False,physical_ownership_qualified=False)))


if __name__=='__main__':
    main()
