#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe FS/GS plans on owned buffers; numerical addresses are opaque data."""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,secrets,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Arch-prctl-plan qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_arch_prctl_plan_build_support as native
MASK=(1<<64)-1
LIMIT=0x7ffffffff000
SIZES=(16,32,160)
GUARD=64
OPTIONS={0x1002:1,0x1001:2,0x1003:3,0x1004:4}
ADDRESSES=(0,1,15,4095,4096,0xffffffff,1<<32,0x40000000,0x40200000,
           LIMIT-1,LIMIT,LIMIT+1,(1<<47)-1,1<<47,(1<<63)-1,1<<63,MASK-1,MASK)
HIGH_WORDS=(0,1<<32,1<<63,0xffffffff00000000,0x13579bdf00000000)
sha,identity=native.sha,native.identity

def words(*values):
    return struct.pack('<'+'Q'*len(values),*(value&MASK for value in values))

def expected_plan(request,snapshot):
    """Independent integer model, separate from the HIA author and builder."""
    option,argument=struct.unpack('<2Q',request[:16])
    old=list(struct.unpack('<4Q',snapshot[:32]))
    operation=option&0xffffffff;action=OPTIONS[operation]
    proposed=list(old);result=0;target=value=count=msr=apply=copyout=0
    if operation in (0x1001,0x1002):
        if argument>=0x7ffffffff000:
            result=MASK
        else:
            which=0 if operation==0x1002 else 1
            proposed[which]=argument;proposed[which+2]=0
            msr=0xc0000100 if which==0 else 0xc0000102;apply=1
    else:
        target=argument;value=old[0 if operation==0x1003 else 1]
        count=8;copyout=1
    return words(1,operation,action,result,option,argument,*old,*proposed,
                 target,value,count,msr,apply,copyout)

def prediction(operation,before,lengths):
    assert operation in ('plan','validate') and len(before)==len(lengths)==3
    assert all(0<=n<=len(b) for b,n in zip(before,lengths,strict=True))
    unchanged=list(map(bytes,before))
    if tuple(lengths)!=SIZES:return MASK-21,unchanged
    option=int.from_bytes(before[0][:8],'little')&0xffffffff
    if option not in OPTIONS:return 1,unchanged
    old=struct.unpack('<4Q',before[1][:32])
    if old[2]>65535 or old[3]>65535:return MASK-21,unchanged
    planned=expected_plan(before[0],before[1])
    if operation=='validate':
        return (0 if before[2][:160]==planned else MASK-115),unchanged
    unchanged[2]=planned+unchanged[2][160:]
    return 0,unchanged

class Root:
    def __init__(self,raw):
        data=b'\x69'*GUARD+bytes(raw)+b'\xb7'*GUARD
        self.owner=C.create_string_buffer(data,len(data))
        self.pointer=C.addressof(self.owner)+GUARD
    def read(self):
        data=self.owner.raw
        assert data[:GUARD]==b'\x69'*GUARD and data[-GUARD:]==b'\xb7'*GUARD
        return data[GUARD:-GUARD]

def roots(seed,name,option,argument,state,*,lengths=SIZES):
    sizes=[max(wanted,n)+16 for wanted,n in zip(SIZES,lengths,strict=True)]
    result=[bytearray(hashlib.shake_256(seed+name.encode()+bytes([i])).digest(size))
            for i,size in enumerate(sizes)]
    result[0][:16]=words(option,argument);result[1][:32]=words(*state)
    return list(map(bytes,result))

def shape_cases():
    rows=[]
    for index,size in enumerate(SIZES):
        for bad in (0,1,size-1,size+1,size+8):
            ns=list(SIZES);ns[index]=bad;rows.append(tuple(ns))
    rows.extend(((0,0,0),(15,31,159),(17,33,161)))
    assert len(rows)==len(set(rows))==18
    return rows

def cases(seed):
    result=[]
    def add(name,operation,category,before,lengths=SIZES,previous=None):
        result.append(dict(id=name,operation=operation,category=category,
            before=list(map(bytes,before)),lengths=list(lengths),previous=previous))
    def pair(name,category,option,argument,state,lengths=SIZES):
        before=roots(seed,name,option,argument,state,lengths=lengths)
        add(name,'plan',category,before,lengths)
        _,after=prediction('plan',before,lengths)
        add(name+'/validate','validate',category,after,lengths,previous=name)
    for oi,option in enumerate(OPTIONS):
        for ai,argument in enumerate(ADDRESSES):
            for hi,high in enumerate(HIGH_WORDS):
                index=oi*1000+ai*10+hi
                state=(ADDRESSES[(ai+7)%len(ADDRESSES)],MASK^(1<<(index%64)),
                       (0,0x2b,0x63,65535)[index%4],(65535,0x63,0x2b,0)[index%4])
                pair(f'boundary-{oi}-{ai}-{hi}','boundary',high|option,argument,state)
    for index in range(64):
        raw=hashlib.shake_256(seed+b'random'+str(index).encode()).digest(48)
        option,argument,fs,gs,fsi,gsi=struct.unpack('<6Q',raw)
        option=(option&0xffffffff00000000)|list(OPTIONS)[index%4]
        pair(f'random-{index}','random',option,argument,(fs,gs,fsi&65535,gsi&65535))
    absent=(0,1,0x1000,0x1005,0x1011,0x1012,0x1021,0x2001,0x4001,0x5001,0x80000000,0xffffffff)
    for index,option in enumerate(absent):
        for hi,high in enumerate(HIGH_WORDS):
            pair(f'unhandled-{index}-{hi}','unhandled',high|option,MASK,(MASK,1<<63,MASK,MASK))
    for index,lengths in enumerate(shape_cases()):
        pair(f'shape-{index}','shape',0x1002,1,(0,0,0,0),lengths)
    for which in (2,3):
        for value in (65536,1<<63,MASK):
            for option in OPTIONS:
                state=[MASK,1<<63,0x2b,0x63];state[which]=value
                pair(f'selector-{which}-{value}-{option}','selector',option,1,state)
    base=roots(seed,'freshness',0x13579bdf00001004,MASK,(0x8123456789abcdef,MASK,0x2b,0x63))
    base=prediction('plan',base,SIZES)[1]
    for which,size in enumerate(SIZES):
        for bit in range(size*8):
            changed=list(map(bytearray,base));changed[which][bit//8]^=1<<(bit%8)
            add(f'freshness-{which}-{bit}','validate','freshness',changed)
    state=(0,0,0x2b,0x63)
    for index in range(32):
        option=(0x1002,0x1003,0x1001,0x1004)[index%4]
        before=roots(seed,f'sequence-{index}',option,ADDRESSES[index%len(ADDRESSES)],state)
        add(f'sequence-{index}','plan','sequence',before)
        _,after=prediction('plan',before,SIZES)
        add(f'sequence-{index}/validate','validate','sequence',after,previous=f'sequence-{index}')
        # This evolves only a private model snapshot, never hardware or a live task.
        state=struct.unpack('<4Q',after[2][80:112])
    assert len(result)==len({row['id'] for row in result})==2780
    return result

def source_paths():
    paths={Path(__file__).resolve(),ROOT/'docs/native-disk-init-arch-prctl-plan.md',
        ROOT/'tests/record_arch_prctl_plan_ci.py',
        ROOT/'.github/workflows/native-hia-arch-prctl-plan.yml',*native.source_paths()}
    return sorted(paths)

def inventory(rows):
    return [dict(id=r['id'],operation=r['operation'],category=r['category'],
        lengths=r['lengths'],previous=r['previous'],before_sha256=list(map(sha,r['before'])),
        allocation_bytes=list(map(len,r['before']))) for r in rows]

def load_functions(path):
    path=Path(path);before=identity(path);raw=path.read_bytes()
    parsed=native.elf(raw);section=parsed['sections']['.text']
    library=C.CDLL(str(path));functions={}
    for operation,name in zip(('plan','validate'),native.EXPORTS,strict=True):
        function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
        functions[operation]=function
    base=C.cast(functions['plan'],C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert identity(path)==before
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,functions,reread

def verify_saved(output):
    """Read saved data and journals again without adding native invocations."""
    output=Path(output);seed=(output/'seed.bin').read_bytes()
    assert len(seed)==32
    rows=cases(seed);wanted=inventory(rows)
    assert json.loads((output/'case-inventory.json').read_bytes())==wanted
    observed={};counts={};payload_bytes=guard_bytes=0
    with gzip.open(output/'trace.jsonl.gz','rt',encoding='utf-8') as stream, (output/'attempts.jsonl').open() as journal:
        for case,entry,line in zip(rows,wanted,stream,strict=True):
            row=json.loads(line)
            assert {key:row[key] for key in entry}==entry and row['normal_return'] is True
            before_guarded=[bytes.fromhex(v) for v in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(v) for v in row['after_guarded_hex']]
            assert len(before_guarded)==len(after_guarded)==3
            for data,n in zip(before_guarded+after_guarded,entry['allocation_bytes']*2,strict=True):
                assert len(data)==n+2*GUARD and data[:GUARD]==b'\x69'*GUARD and data[-GUARD:]==b'\xb7'*GUARD
            before=[data[GUARD:-GUARD] for data in before_guarded]
            after=[data[GUARD:-GUARD] for data in after_guarded]
            assert before==case['before'] and list(map(sha,before))==entry['before_sha256']
            code,expected=prediction(case['operation'],before,case['lengths'])
            assert row['actual']==row['expected_result']==code and after==expected
            if case['category']=='freshness':assert code!=0
            if case['previous'] is not None:assert before==observed[case['previous']]
            observed[case['id']]=after
            begin=json.loads(next(journal));returned=json.loads(next(journal))
            assert begin==dict(entry,stage='before_call',expected_result=code)
            assert returned==dict(id=case['id'],stage='returned',actual=code,
                after_guarded_sha256=list(map(sha,after_guarded)))
            ranges=sorted([p-GUARD,p+n+GUARD] for p,n in zip(row['addresses'],entry['allocation_bytes'],strict=True))
            assert row['allocation_ranges']==ranges
            assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
            key=case['operation'];counts[key]=counts.get(key,0)+1
            payload_bytes+=sum(entry['allocation_bytes']);guard_bytes+=6*GUARD
        assert next(journal,None) is None
    assert len(observed)==2780 and counts==dict(plan=558,validate=2222)
    return dict(complete_case_inventory_replayed=True,complete_attempt_return_journal_replayed=True,
        ordinary_native_calls=2780,planner_calls=558,validator_calls=2222,
        freshness_data_controls=1664,complete_owned_payload_bytes=payload_bytes,
        complete_guard_bytes=guard_bytes,native_calls_added=0)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--native-report',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    args=ap.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-arch-prctl-plan-host.v1',status='FAIL',output=str(out),
        ordinary_native_calls=0,attempted_calls=0,planner_calls=0,validator_calls=0,
        actual_arch_prctl_calls=0,hardware_register_accesses=0,user_pointer_dereferences=0,
        privileged_host_executions=0,guest_executions=0,deliberate_memory_faults=0,
        invalid_memory_probes=0,protected_memory_probes=0,machine_code_mutations=0,
        compiled_control_calls=0,runtime_qualified=False,hardware_apply_qualified=False,
        get_copyout_qualified=False,full_linux_acceptance='HOLD')
    try:
        assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
        built=native.verify(json.loads(args.native_report.read_bytes()))
        gate=built['graph']['prelink']
        assert tuple(gate[k] for k in ('objects','records','relocations','object_capacity','code'))==(1,2,0,24,0)
        report['native_report']=identity(args.native_report.resolve())
        report['host_python']=identity(Path(sys.executable).resolve())
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data)
        report['source_inputs']=inputs
        seed=secrets.token_bytes(32);(out/'seed.bin').write_bytes(seed)
        rows=cases(seed);expected_inventory=inventory(rows)
        native.write_json(out/'case-inventory.json',expected_inventory)
        library,functions,reread=load_functions(built['shared_library']['path'])
        report['categories']={}
        with gzip.open(out/'trace.jsonl.gz','wt',encoding='utf-8') as trace,(out/'attempts.jsonl').open('w') as journal:
            for case,entry in zip(rows,expected_inventory,strict=True):
                owned=[Root(raw) for raw in case['before']]
                addresses=[root.pointer for root in owned]
                ranges=sorted([p-GUARD,p+n+GUARD] for p,n in zip(addresses,entry['allocation_bytes'],strict=True))
                assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
                before=[root.owner.raw for root in owned]
                expected_code,expected_after=prediction(case['operation'],case['before'],case['lengths'])
                journal.write(json.dumps(dict(entry,stage='before_call',expected_result=expected_code))+'\n');journal.flush()
                report['attempted_calls']+=1
                argv=[v for pair in zip(addresses,case['lengths'],strict=True) for v in pair]
                actual=int(functions[case['operation']](*argv))
                after=[root.read() for root in owned];after_guarded=[root.owner.raw for root in owned]
                report['ordinary_native_calls']+=1
                report['planner_calls' if case['operation']=='plan' else 'validator_calls']+=1
                journal.write(json.dumps(dict(id=case['id'],stage='returned',actual=actual,
                    after_guarded_sha256=list(map(sha,after_guarded))))+'\n');journal.flush()
                trace.write(json.dumps(dict(entry,expected_result=expected_code,actual=actual,normal_return=True,
                    addresses=addresses,allocation_ranges=ranges,before_guarded_hex=[x.hex() for x in before],
                    after_guarded_hex=[x.hex() for x in after_guarded]))+'\n');trace.flush()
                assert actual==expected_code and after==expected_after,(case['id'],actual,expected_code)
                if case['category']=='freshness':assert actual!=0
                category=case['category'];report['categories'][category]=report['categories'].get(category,0)+1
                reread()
        assert report['ordinary_native_calls']==report['attempted_calls']==2780
        assert report['planner_calls']==558 and report['validator_calls']==2222
        report['independent_trace_readback']=verify_saved(out)
        native.verify(built);reread()
        assert identity(Path(sys.executable).resolve())==report['host_python']
        assert identity(args.native_report.resolve())==report['native_report']
        assert {str(p.relative_to(ROOT)) for p in source_paths()}==set(inputs)
        for name,row in inputs.items():
            assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        artifacts={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*')) if p.is_file()}
        native.write_json(out/'artifacts.json',artifacts)
        assert all(identity(out/name)==row for name,row in artifacts.items())
        report.update(status='PASS',complete_allocated_roots_compared=True,
            all_declared_extents_allocated=True,all_roots_pairwise_disjoint=True,
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            freshness_data_controls=1664,logical_root_bytes=list(SIZES),
            standalone_stack=built['stack'],artifact_manifest=identity(out/'artifacts.json'))
    except BaseException as error:
        report['error']=repr(error);raise
    finally:native.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','ordinary_native_calls','planner_calls',
        'validator_calls','freshness_data_controls','actual_arch_prctl_calls','guest_executions','runtime_qualified')}))

if __name__=='__main__':main()
