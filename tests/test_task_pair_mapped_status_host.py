#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute mapped-status task histories with ordinary allocated guarded roots."""
from __future__ import annotations
import argparse, ctypes as C, gzip, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_pair_mapped_status_build_support as native
import task_pair_mapped_status_oracle as oracle
MASK=(1<<64)-1
SCHEMA='heptakernel.task-pair-mapped-status-host.v2'
GUARD=64
OFFSETS=(None,0,1,3,9,63,64,127,251,255,256,257,259,1023,2047,4088,4091,4092)
CODES=(0,42,255,0x100000080)

class Root:
    def __init__(self,raw):
        self.size=len(raw)
        self.storage=C.create_string_buffer(b'\x69'*GUARD+bytes(raw)+b'\xb7'*GUARD,2*GUARD+len(raw))
        self.pointer=C.addressof(self.storage)+GUARD
    def data(self):
        raw=self.storage.raw
        assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
        return raw[GUARD:-GUARD]

def sources():return sorted(set(native.source_paths())|{Path(__file__).resolve(),Path(oracle.__file__).resolve()})

def initial(index):
    parent=1001+2*index;child=parent+1
    config=oracle.words(0x3130435054414948,1,parent,17+index,child,97+index,
        0x1000,0x2000,0x602000,0x603000,0x400000,0x400100,0x600000,0x600100,0x400000,0x600000)
    frames=bytes(120)+oracle.words(0x400000,0x33,0x202,0x602000,0x3b)
    frames+=bytes(120)+oracle.words(0x400100,0x33,0x202,0x603000,0x3b)
    return config,frames

def raw_frame(authority,nr=39,*,pid=MASK,status=0,options=0,rusage=0,code=None):
    selected=oracle.word(authority,24)
    raw=bytearray(authority[320+160*selected:480+160*selected])
    for at,value in ((112,nr),(64,pid if code is None else code),(72,status),(96,options),(40,rusage),
                     (104,oracle.word(raw,120)),(32,oracle.word(raw,136))):oracle.put(raw,at,value)
    return bytes(raw)

def validate_row(row):
    before=[bytes.fromhex(x) for x in row['before']];after=[bytes.fromhex(x) for x in row['after']]
    if row['kind']=='init':
        assert row['result']==0 and after==[before[0],before[1],oracle.initial_authority(before[0],before[1])]
    elif row['kind']=='scope-refusal':
        assert row['result']==0 and after[0]==before[0] and after[2]==before[2]
        assert after[1][640:768]==before[1][640:768]
        assert oracle.word(after[1],432)==((-95)&MASK)
        assert oracle.word(after[1],296)==oracle.word(before[1],296)
        assert oracle.word(after[1],16)==oracle.word(before[1],16)+1 and oracle.word(after[1],24)==0
    else:
        action,authority,page,imports=oracle.transition(int(row['kind']=='pit'),before[0],before[1],before[2])
        assert (row['result'],after)==(action,[before[0],authority,page]),row['name']
        assert row['imports']==imports
    assert len(row['roots'])==len(before)
    spans=sorted((r['pointer']-GUARD,r['pointer']+r['bytes']+GUARD) for r in row['roots'])
    assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    assert [r['bytes'] for r in row['roots']]==list(map(len,before))

def run(report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    built=json.loads(Path(report).read_bytes());native.verify(built)
    inputs={str(p.relative_to(ROOT)):native.identity(p) for p in sources()}
    for name in inputs:
        path=output/'inputs'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes((ROOT/name).read_bytes())
    library_path=Path(built['shared_library']['path']);raw=library_path.read_bytes();parsed=native.elf(raw)
    library=C.CDLL(str(library_path));functions={}
    for name,count in zip(native.CALLER_EXPORTS,(3,2,3),strict=True):
        f=getattr(library,name);f.argtypes=[C.c_void_p,C.c_size_t]*count;f.restype=C.c_uint64;functions[name]=f
    bases={C.cast(getattr(library,name),C.c_void_p).value-parsed['symbols'][name]['value'] for name in native.EXPORTS}
    assert len(bases)==1;base=bases.pop();text=parsed['sections']['.text']
    def loaded():
        assert library_path.read_bytes()==raw
        assert C.string_at(base+text['address'],text['size'])==text['data']
    retained=[];total=0;histories=0;refusals=0
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),native_report=native.identity(report),
        source_inputs=inputs,guest_executions=0,privileged_host_calls=0,runtime_qualified=False,
        default_wait4_qualified=False,full_linux_acceptance='HOLD')
    journal=gzip.open(output/'observations.jsonl.gz','wt')
    def call(name,kind,roots):
        nonlocal total
        retained.extend(roots);before=[r.data() for r in roots];loaded()
        args=[v for r in roots for v in (r.pointer,r.size)]
        export=native.CALLER_EXPORTS[0 if kind=='init' else 1 if kind=='pit' else 2]
        args=args[:4] if kind=='pit' else args
        value=int(functions[export](*args));total+=1
        after=[r.data() for r in roots];loaded()
        row=dict(index=total-1,name=name,kind=kind,result=value,
            roots=[dict(pointer=r.pointer,bytes=r.size) for r in roots],
            before=[x.hex() for x in before],after=[x.hex() for x in after])
        if kind not in ('init','scope-refusal'):
            row['imports']=oracle.transition(int(kind=='pit'),before[0],before[1],before[2])[3]
        journal.write(json.dumps(row,sort_keys=True)+'\n');journal.flush();validate_row(row)
        return value
    try:
        for offset in OFFSETS:
            for pending in (False,True):
                for code in CODES:
                    config,frames=initial(histories);a=Root(bytes(1280));page=Root(bytes((i*31+histories)%256 for i in range(4096)))
                    call(f'{histories}:init','init',[Root(config),Root(frames),a])
                    pointer=0 if offset is None else 0x600000+offset
                    def step(label,nr,**kw):return call(f'{histories}:{label}','syscall',[Root(raw_frame(a.data(),nr,**kw)),a,page])
                    for nr in (39,186,110):step('parent-identity',nr)
                    step('nohang',61,status=pointer,options=0x100000001)
                    call(f'{histories}:pit','pit',[Root(raw_frame(a.data())),a,page])
                    for nr in (39,186,110):step('child-identity',nr)
                    if pending:step('yield',24);step('blocking',61,status=pointer)
                    step('exit-child',60 if code%2 else 231,code=code)
                    if not pending:step('ready-wait',61,status=pointer)
                    step('repeat',61,status=pointer,options=1);step('parent-exit',60,code=0)
                    assert oracle.word(a.data(),24)==2 and oracle.word(a.data(),296)==5
                    histories+=1
        for status,rusage in [(0x5fffff,0),(0x600ffd,0),(0x601000,0),(MASK,0),(0x1000000000600100,0),(0x600100,1)]:
            config,frames=initial(histories+refusals);a=Root(bytes(1280));page=Root(b'\x5a'*4096)
            call(f'refusal:{refusals}:init','init',[Root(config),Root(frames),a])
            call(f'refusal:{refusals}','scope-refusal',[Root(raw_frame(a.data(),61,status=status,rusage=rusage,options=1)),a,page]);refusals+=1
        assert (histories,refusals,total)==(144,6,1956),(histories,refusals,total)
        for root in retained:root.data()
        native.verify(built);loaded()
        assert inputs=={str(p.relative_to(ROOT)):native.identity(p) for p in sources()}
        result.update(status='PASS',actual_subject_calls=total,normal_histories=histories,
            numeric_scope_refusals=refusals,host_qualified=True,loaded_text_sha256=native.sha(text['data']))
    except BaseException as exc:
        result.update(error=repr(exc),actual_subject_calls=total,completed_histories=histories,host_qualified=False);raise
    finally:
        journal.close();result['journal']=native.identity(output/'observations.jsonl.gz')
        (output/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    replay(output);return result

def replay(output):
    output=Path(output).resolve();r=json.loads((output/'report.json').read_bytes())
    assert r['schema']==SCHEMA and r['status']=='PASS'
    assert native.identity(r['native_report']['path'])==r['native_report']
    native.verify(json.loads(Path(r['native_report']['path']).read_bytes()))
    assert r['source_inputs']=={str(p.relative_to(ROOT)):native.identity(p) for p in sources()}
    for name,row in r['source_inputs'].items():assert native.sha((output/'inputs'/name).read_bytes())==row['sha256']
    assert native.identity(r['journal']['path'])==r['journal']
    with gzip.open(r['journal']['path'],'rt') as stream:
        count=0
        for count,line in enumerate(stream,1):
            row=json.loads(line);assert row['index']==count-1;validate_row(row)
    assert count==r['actual_subject_calls']==1956
    return dict(status='PASS',replayed_calls=count,new_subject_calls=0,new_guest_executions=0)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--native-report',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify-existing',type=Path);a=p.parse_args()
    if a.verify_existing:
        assert a.native_report is a.output is None;answer=replay(a.verify_existing)
    else:
        assert a.native_report and a.output;r=run(a.native_report,a.output)
        answer={k:r[k] for k in ('status','actual_subject_calls','normal_histories','numeric_scope_refusals','guest_executions','runtime_qualified')}
    print(json.dumps(answer,sort_keys=True))
if __name__=='__main__':main()
