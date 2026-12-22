#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and replay bounded pair syscall-number cases with complete buffers.

The Linux entry reference fixes the low32 interpretation. The oracle reads a
little-endian u32, independently of the HIA u64 AND. Host calls establish only
buffer semantics; the separate normal PC/Q35 campaign establishes transfers.
"""
from __future__ import annotations
import argparse, collections, ctypes, json, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_pair_syscall32_build_support as native
import task_pair_syscall32_oracle as oracle
SCHEMA='heptakernel.task-pair-syscall32-host.v1'
MASK=(1<<64)-1
HIGH=(0,1<<32,1<<63,0xffffffff00000000,0x13579bdf00000000)
SUPPORTED=(24,39,60,61,110,186,231)
UNSUPPORTED=tuple(0x40000000|n for n in SUPPORTED)+(0x40000000,0x80000000,0xffffffff,0x7fffffff,0)
sha,identity=native.sha,native.identity
word,put,words=oracle.word,oracle.put,oracle.words
PREFIX=bytes(range(16));SUFFIX=bytes(range(240,256))
CONFIG=words(0x3130435054414948,1,1,1,2,1,0x1000,0x2000,
    0x602000,0x603000,0x400000,0x400100,0x600000,0x600100,0x400000,0x600000)
FRAMES=bytes(120)+words(0x400000,0x33,0x202,0x602000,0x3b)
FRAMES+=bytes(120)+words(0x400100,0x33,0x202,0x603000,0x3b)
PAGE=bytes((i*29+17)&255 for i in range(4096))

def write_json(path,row):Path(path).write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
def source_paths():
    return sorted(set(native.source_paths())|{Path(__file__).resolve(),Path(oracle.__file__).resolve()})
def inputs():return {str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
def reread(output,rows):
    assert rows==inputs()
    for name,row in rows.items():
        raw=(output/'inputs'/name).read_bytes();assert (len(raw),sha(raw))==(row['bytes'],row['sha256'])

def raw_frame(slot,number,index,*,pid=MASK,options=0,code=0x10000002a):
    r=[(0x9e3779b97f4a7c15*(i+1))&MASK for i in range(20)]
    r[4]=0x202;r[5]=0;r[8]=pid if (number&0xffffffff)==61 else code
    r[9]=0x600100;r[12]=options;r[13]=0x400200+slot*0x400+index*16
    r[14]=number;r[15]=r[13];r[16]=0x33;r[17]=0x202;r[18]=0x602000+slot*0x1000;r[19]=0x3b
    return words(*r)

def transition(kind,raw,authority,page):
    current=word(authority,24)
    if kind=='pit':return oracle.transition(1,raw,authority,page)[:3]
    number=struct.unpack_from('<I',raw,112)[0]
    scope=(number==61 and current==1) or (number in (60,231) and current==0 and word(authority,296)!=5)
    if scope or number in (39,186,110) or number not in SUPPORTED:
        result=-95 if scope else (word(authority,192+64*current) if number in (39,186)
            else word(authority,216+64*current) if number==110 else -38)
        a=bytearray(authority);put(a,16,word(a,16)+1)
        a[320+160*current:480+160*current]=raw;put(a,432+160*current,result);put(a,56,current)
        return current,bytes(a),page
    return oracle.transition(0,raw,authority,page)[:3]

def scenarios():
    result=[]
    def one(category,slot,number):
        requests=([dict(kind='pit',slot=0,number=0xfedcba9800000027)] if slot else [])
        requests.append(dict(kind='syscall',slot=slot,number=number))
        result.append(dict(name=f'{category}-{slot}-{number:016x}',category=category,requests=requests))
    for high in HIGH:
        for slot in (0,1):
            for number in (39,186,110):one('identity',slot,high|number)
            for number in UNSUPPORTED:one('unsupported',slot,high|number)
        for slot,number in ((0,60),(0,231),(1,61)):one('retained-scope',slot,high|number)
        for pending in (0,1):
            for exact in (0,1):
                for kind in (60,231):
                    pid=2 if exact else MASK
                    common=dict(pid=pid,options=0xffffffff00000000)
                    q=[dict(kind='syscall',slot=0,number=high|61,**(common|dict(options=0xffffffff00000001))),
                       dict(kind='pit',slot=0,number=0xfedcba9800000027)]
                    if pending:q.extend([dict(kind='syscall',slot=1,number=high|24),dict(kind='syscall',slot=0,number=high|61,**common)])
                    q.append(dict(kind='syscall',slot=1,number=high|kind,code=0xffffffff80000080 if kind==231 else 0x10000002a))
                    if not pending:q.append(dict(kind='syscall',slot=0,number=high|61,**common))
                    q.extend([dict(kind='syscall',slot=0,number=high|61,**(common|dict(options=0xffffffff00000001))),
                              dict(kind='syscall',slot=0,number=high|60)])
                    result.append(dict(name=f'normal-p{pending}-s{exact}-e{kind}-h{high:016x}',category='normal',requests=q))
    assert len(result)==205 and len({row['name'] for row in result})==205
    return result

def model(scenario):
    authority=oracle.initial_authority(CONFIG,FRAMES);page=PAGE
    rows=[dict(kind='init',export='native_task_pair_init',result=0,
        before=[CONFIG,FRAMES,bytes(1280)],after=[CONFIG,FRAMES,authority],immutable=[0,1])]
    for index,request in enumerate(scenario['requests']):
        q=dict(request);kind=q.pop('kind');slot=q.pop('slot');number=q.pop('number')
        assert word(authority,24)==slot
        raw=raw_frame(slot,number,index,**q);before=[raw,authority]+([] if kind=='pit' else [page])
        action,new_a,new_p=transition(kind,raw,authority,page)
        if kind=='syscall' and slot==1 and (number&0xffffffff) in (60,231):
            assert word(new_a,592)==number and word(new_a,1192)==word(new_a,760)==(number&0xffffffff)
        rows.append(dict(kind=kind,export='native_task_pair_pit_capture' if kind=='pit' else 'native_task_pair_syscall',
            result=action,before=before,after=[raw,new_a]+([] if kind=='pit' else [new_p]),immutable=[0]))
        authority,page=new_a,new_p
    return rows

class Buffer:
    def __init__(self,raw):
        self.size=len(raw);self.storage=ctypes.create_string_buffer(PREFIX+raw+SUFFIX,self.size+32)
    def arguments(self):return ctypes.c_void_p(ctypes.addressof(self.storage)+16),ctypes.c_uint64(self.size)
    def complete(self):return self.storage.raw
    def payload(self):
        raw=self.complete();assert raw[:16]==PREFIX and raw[-16:]==SUFFIX
        return raw[16:-16]
    def interval(self):
        start=ctypes.addressof(self.storage);return [start,start+self.size+32]

class Loaded:
    """Bind every loaded export and complete text to sealed original bytes."""
    def __init__(self,bound,snapshot):
        self.path=Path(bound['shared_library']['path']);self.original=self.path.read_bytes()
        assert identity(self.path)==bound['shared_library']
        assert snapshot['payloads']==[self.original] and snapshot['seals']==15
        self.snapshot=snapshot;self.parsed=native.elf(self.original)
        self.library=ctypes.CDLL(str(snapshot['paths'][0]));self.functions={}
        for name in native.CALLER_EXPORTS:
            f=getattr(self.library,name);f.restype=ctypes.c_uint64
            f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*(2 if 'pit_capture' in name else 3)
            self.functions[name]=f
        bases={ctypes.cast(getattr(self.library,n),ctypes.c_void_p).value-self.parsed['symbols'][n]['value'] for n in native.EXPORTS}
        assert len(bases)==1;self.base=bases.pop();self.text=self.parsed['sections']['.text']
        assert native.text_bindings(bound['caller'],bound['raw_wait'],bound['terminal'],self.path)==bound['native_text_binding']
        self.reread()
    def reread(self):
        assert self.path.read_bytes()==self.original
        assert self.snapshot['paths'][0].read_bytes()==self.original
        for name in native.EXPORTS:
            assert ctypes.cast(getattr(self.library,name),ctypes.c_void_p).value==self.base+self.parsed['symbols'][name]['value']
        assert ctypes.string_at(self.base+self.text['address'],self.text['size'])==self.text['data']
    def receipt(self):
        return dict(library=identity(self.path),linux_memfd_seals=15,
            complete_loaded_text_bytes=self.text['size'],complete_loaded_text_sha256=sha(self.text['data']),
            bound_export_names=list(native.EXPORTS),unchanged_provider_objects=2,
            loaded_text_checked_before_and_after_every_call=True)

def root_ids(scenario,index,row):
    prefix=scenario['name']+':'
    names=['config','frames','authority'] if row['kind']=='init' else [f'raw-{index}','authority']+([] if row['kind']=='pit' else ['page'])
    return [prefix+name for name in names]

def source_check():
    """Check deterministic sources and independent fixture design; no native load."""
    native.source_binding();rows=scenarios();calls=sum(len(model(s)) for s in rows)
    assert calls==710
    categories=dict(collections.Counter(s['category'] for s in rows))
    assert categories==dict(identity=30,unsupported=120,**{'retained-scope':15},normal=40)
    for scenario in rows:
        chain=model(scenario)
        if scenario['category']=='normal':
            assert chain[-1]['result']==2 and word(chain[-1]['after'][1],24)==2
    return dict(status='PASS',scenarios=len(rows),planned_native_calls=calls,categories=categories,
        native_calls=0,guest_boots=0,source_binding=native.generation.verify())

def inventory(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*'))
        if p.is_file() and p.name!='report.json' and p.name!='progress.json'}

def verify_existing(output):
    output=Path(output).resolve();r=json.loads((output/'report.json').read_bytes())
    assert r['schema']==SCHEMA and r['status']=='PASS' and r['host_qualified'] is True
    reread(output,r['source_inputs']);assert identity(r['native_report']['path'])==r['native_report']
    native.verify(json.loads(Path(r['native_report']['path']).read_bytes()))
    assert r['output_files']==inventory(output)
    expected=[];counts=collections.Counter();retained={};addresses={};reuses=0
    for scenario in scenarios():
        for index,row in enumerate(model(scenario)):
            directory=output/'calls'/scenario['name']/f'{index:02d}'
            actual=json.loads((directory/'call.json').read_bytes())
            assert type(actual['result']) is int and actual['result']==row['result'] and actual['export']==row['export']
            assert actual['immutable']==row['immutable']
            ids=root_ids(scenario,index,row);assert actual['root_ids']==ids
            reused=[key for key in ids if key in retained];assert actual['reused_root_ids']==reused
            assert len(actual['allocation_ranges'])==len(ids)
            intervals=sorted(actual['allocation_ranges']);assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
            for i,(before,after) in enumerate(zip(row['before'],row['after'],strict=True)):
                assert (directory/f'{i}.before.bin').read_bytes()==PREFIX+before+SUFFIX
                assert (directory/f'{i}.after.bin').read_bytes()==PREFIX+after+SUFFIX
                key=ids[i];bounds=actual['allocation_ranges'][i]
                assert all(type(n) is int for n in bounds) and bounds[1]-bounds[0]==len(before)+32
                if key in retained:
                    assert retained[key]==before and addresses[key]==bounds;reuses+=1
                else:addresses[key]=bounds
                retained[key]=after
            assert actual['files']=={p.name:identity(p) for p in sorted(directory.glob('*.bin'))}
            counts[row['export']]+=1;expected.append(identity(directory/'call.json'))
    assert expected==r['calls'] and dict(counts)==r['calls_by_export']
    assert r['actual_native_calls']==len(expected)==710
    assert r['attempted_native_calls']==r['raw_observed_calls']==r['verified_native_calls']==710
    assert r['retained_root_reuses']==reuses and r['retained_allocation_count']==len(retained)
    intervals=sorted(addresses.values());assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert r['scenario_count']==205 and r['normal_lifecycle_scenarios']==40
    assert r['runtime_qualified'] is r['bounded_pair_runtime_qualified'] is r['default_wait4_qualified'] is False
    assert r['guest_boots']==r['actual_task_terminations']==r['privileged_host_executions']==0
    assert r['full_linux_acceptance']=='HOLD' and r['all_sources_library_and_outputs_reread'] is True
    assert r['library']['bound_export_names']==list(native.EXPORTS)
    assert r['library']['linux_memfd_seals']==15 and r['library']['unchanged_provider_objects']==2
    assert r['library']['loaded_text_checked_before_and_after_every_call'] is True
    library=native.elf(Path(r['library']['library']['path']).read_bytes())
    assert r['library']['library']==identity(r['library']['library']['path'])
    assert r['library']['complete_loaded_text_bytes']==library['sections']['.text']['size']
    assert r['library']['complete_loaded_text_sha256']==sha(library['sections']['.text']['data'])
    assert r['output_files']==inventory(output)
    return dict(status='PASS',replayed_native_calls=len(expected),new_native_calls=0,new_guest_boots=0)

def run(output,native_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    native_report=Path(native_report).resolve();bound=json.loads(native_report.read_bytes());native.verify(bound)
    rows=inputs()
    for name,row in rows.items():
        p=output/'inputs'/name;p.parent.mkdir(parents=True,exist_ok=True);raw=(ROOT/name).read_bytes()
        assert (len(raw),sha(raw))==(row['bytes'],row['sha256']);p.write_bytes(raw)
    r=dict(schema=SCHEMA,status='FAIL',source_inputs=rows,native_report=identity(native_report),
        host_qualified=False,runtime_qualified=False,bounded_pair_runtime_qualified=False,default_wait4_qualified=False,
        guest_boots=0,actual_task_terminations=0,privileged_host_executions=0,full_linux_acceptance='HOLD',
        actual_native_calls=0,attempted_native_calls=0,raw_observed_calls=0,verified_native_calls=0,
        retained_root_reuses=0,retained_allocation_count=0,calls=[],calls_by_export={},all_sources_library_and_outputs_reread=False)
    write_json(output/'report.json',r)
    try:
        assert ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_uint64)==8
        source_check();counts=collections.Counter();retained={}
        library=bound['shared_library']
        with native.unified.sealed_objects([Path(library['path'])],[library['sha256']]) as snapshot:
            loaded=Loaded(bound,snapshot);r['library']=loaded.receipt()
            for scenario in scenarios():
                reread(output,rows)
                for index,row in enumerate(model(scenario)):
                    directory=output/'calls'/scenario['name']/f'{index:02d}';directory.mkdir(parents=True)
                    ids=root_ids(scenario,index,row);reused=[];buffers=[]
                    for key,before in zip(ids,row['before'],strict=True):
                        if key in retained:
                            buffer=retained[key];assert buffer.payload()==before,(key,'actual retained history')
                            reused.append(key);r['retained_root_reuses']+=1
                        else:buffer=retained[key]=Buffer(before)
                        buffers.append(buffer)
                    intervals=sorted(b.interval() for b in buffers)
                    assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
                    for i,b in enumerate(buffers):(directory/f'{i}.before.bin').write_bytes(b.complete())
                    loaded.reread();r['attempted_native_calls']+=1
                    write_json(output/'progress.json',dict(stage='attempt',scenario=scenario['name'],index=index,
                        attempted_native_calls=r['attempted_native_calls'],completed_native_calls=r['actual_native_calls']))
                    result=int(loaded.functions[row['export']](*(x for b in buffers for x in b.arguments())))
                    r['actual_native_calls']+=1;counts[row['export']]+=1
                    for i,b in enumerate(buffers):(directory/f'{i}.after.bin').write_bytes(b.complete())
                    call=dict(export=row['export'],result=result,immutable=row['immutable'],root_ids=ids,reused_root_ids=reused,
                        allocation_ranges=[b.interval() for b in buffers],
                        files={p.name:identity(p) for p in sorted(directory.glob('*.bin'))})
                    write_json(directory/'call.json',call);r['calls'].append(identity(directory/'call.json'));r['raw_observed_calls']+=1
                    write_json(output/'progress.json',dict(stage='returned',scenario=scenario['name'],index=index,
                        attempted_native_calls=r['attempted_native_calls'],completed_native_calls=r['actual_native_calls'],
                        raw_observed_calls=r['raw_observed_calls'],verified_native_calls=r['verified_native_calls']))
                    loaded.reread()
                    assert result==row['result'],(scenario['name'],index,result,row['result'])
                    for b,expected in zip(buffers,row['after'],strict=True):assert b.complete()==PREFIX+expected+SUFFIX
                    r['verified_native_calls']+=1
                reread(output,rows)
            loaded.reread();assert r['library']==loaded.receipt()
        r['retained_allocation_count']=len(retained)
        r['calls_by_export']=dict(counts)
        native.verify(bound);reread(output,rows)
        assert identity(bound['shared_library']['path'])==bound['shared_library']
        r.update(status='PASS',host_qualified=True,scenario_count=len(scenarios()),normal_lifecycle_scenarios=40,
            all_sources_library_and_outputs_reread=True,output_files=inventory(output))
        write_json(output/'report.json',r);verify_existing(output)
    except BaseException as error:
        r.update(status='FAIL',error=repr(error),host_qualified=False,all_sources_library_and_outputs_reread=False)
        raise
    finally:write_json(output/'report.json',r)
    return r

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--native-report',type=Path)
    p.add_argument('--output',type=Path);p.add_argument('--verify-existing',type=Path);p.add_argument('--source-check',action='store_true');a=p.parse_args()
    if a.source_check:
        assert a.native_report is a.output is a.verify_existing is None;r=source_check()
    elif a.verify_existing:
        assert a.native_report is a.output is None;r=verify_existing(a.verify_existing)
    else:
        assert a.native_report and a.output;r=run(a.output,a.native_report)
        r={k:r[k] for k in ('schema','status','scenario_count','actual_native_calls','host_qualified','guest_boots')}
    print(json.dumps(r,sort_keys=True))
if __name__=='__main__':main()
