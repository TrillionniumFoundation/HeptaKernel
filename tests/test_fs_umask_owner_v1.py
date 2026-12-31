#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Frozen-value, native HIA and host Linux checks for the private fs-mask owner."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('fs umask qualification requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import fs_umask_owner_v1_reference as model
EXPORT = 'native_fs_umask_owner_exchange_v1'
CASES = ROOT/'tests/fs_umask_owner_v1_cases.json'
ROLES, SIZES, MASK = ('request','owner','output'), (64,64,16), (1<<64)-1


def identity(path):
    path=Path(path).resolve(strict=True); raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def encoded(v):
    if isinstance(v,bytes): return {'hex':v.hex()}
    if isinstance(v,(tuple,list)): return [encoded(x) for x in v]
    if isinstance(v,dict): return {k:encoded(x) for k,x in v.items()}
    return v


def save(path,value):
    Path(path).write_text(json.dumps(encoded(value),sort_keys=True,indent=2)+'\n')


def pack(words): return b''.join(int(x).to_bytes(8,'little') for x in words)
def word(raw,at): return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):
    result=bytearray(raw); struct.pack_into('<Q',result,at,value); return bytes(result)


def materialize(fixture,row):
    """Decode only supplied literal data; never calculate an expected decision."""
    case_id,overrides,template_id,reason,status,observed=row
    assert status=='UNEXECUTED' and observed is None
    seed=fixture['seed']
    values=[pack(seed['request_words_u64_le']),pack(seed['owner_words_u64_le']),bytes.fromhex(seed['output_hex'])]
    lengths=tuple(map(int,overrides.get('lengths_u64',seed['lengths_u64'])))
    for i,role in enumerate(ROLES):
        for at,literal in overrides.get(role+'_words',[]): values[i]=put(values[i],at,int(literal))
        if role in overrides.get('snapshot_prefix_bytes',{}): values[i]=values[i][:overrides['snapshot_prefix_bytes'][role]]
        if role in overrides.get('omitted_snapshots',[]): values[i]=None
    template=fixture['expected_templates'][template_id]
    assert template['status']=='UNEXECUTED' and template['observed'] is None
    expected={k:v for k,v in template.items() if k not in ('status','observed')}
    if expected['kind']=='PRIVATE_RETURN':
        for key in ('private_status_u64','normalized_mask_u64','linux_old_mask_u64','resulting_private_revision_u64'):
            expected[key]=None if expected[key] is None else int(expected[key])
        for i,role in enumerate(ROLES):
            recipe=expected[role+'_after']
            if recipe['kind']=='SAME_AS_INPUT': value=values[i]
            elif recipe['kind']=='LITERAL_U64_LE': value=pack(recipe['words'])
            else:
                assert recipe['kind']=='INPUT_WITH_LITERAL_U64_WRITES'
                value=values[i]
                for at,literal in recipe['writes']: value=put(value,at,int(literal))
            expected[role+'_after']=value
    return dict(id=case_id,before=tuple(values),lengths=lengths,expected=expected,reason=reason)


def all_cases(fixture):
    for group in fixture['groups']:
        for raw in group['rows']: yield group['id'],materialize(fixture,raw)


def literal_model(fixture):
    rows=[]
    for group,case in all_cases(fixture):
        expected=case['expected']
        try: actual=model.reference(*case['before'],lengths=case['lengths'])
        except model.ModelDomainError as error:
            assert expected['kind']=='MODEL_DOMAIN_ERROR' and str(error)==expected['message'],case['id']
            actual=dict(kind='MODEL_DOMAIN_ERROR',exception=type(error).__name__,message=str(error))
        else:
            assert expected['kind']=='PRIVATE_RETURN',case['id']
            assert all(actual[k]==v for k,v in expected.items()),case['id']
            assert actual['declared_lengths_u64']==case['lengths']
        rows.append(dict(id=case['id'],group=group,before=case['before'],lengths=case['lengths'],observed=actual))
    kinds=Counter(row['observed']['kind'] for row in rows)
    assert len(rows)==107 and kinds==dict(PRIVATE_RETURN=101,MODEL_DOMAIN_ERROR=6)
    return dict(status='PASS',cases=len(rows),kinds=dict(kinds),rows=rows)


class Buffer:
    """Retained unaligned resident allocation with independent outer canaries."""
    def __init__(self,raw):
        self.size=len(raw); self.storage=(C.c_ubyte*(self.size+71))(); self.offset=35
        C.memset(C.addressof(self.storage),0xD6,len(self.storage))
        self.pointer=C.addressof(self.storage)+self.offset; self.replace(raw)
    def replace(self,raw):
        assert len(raw)==self.size; C.memmove(self.pointer,raw,self.size)
    def snapshot(self): return C.string_at(self.pointer,self.size)
    def checked(self):
        assert C.string_at(C.addressof(self.storage),self.offset)==b'\xd6'*self.offset
        assert C.string_at(self.pointer+self.size,36)==b'\xd6'*36
        return self.snapshot()


def load_function(path):
    library=C.CDLL(str(path)); function=getattr(library,EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3; function.restype=C.c_uint64
    return library,function


def observe(function,buffers,lengths):
    args=[]
    for b,n in zip(buffers,lengths,strict=True): args.extend((b.pointer,n))
    status=int(function(*args)); return status,tuple(b.checked() for b in buffers)


def compare(function,before,lengths=SIZES,buffers=None):
    expected=model.reference(*before,lengths=lengths)
    if buffers is None: buffers=tuple(Buffer(raw) for raw in before)
    actual=observe(function,buffers,lengths)
    wanted=(expected['private_status_u64'],tuple(expected[r+'_after'] for r in ROLES))
    assert actual==wanted,dict(observed=encoded(actual),expected=encoded(wanted))
    return dict(status=actual[0],after=actual[1],decision=expected['decision'])


def literal_native(function,fixture):
    rows=[]; skipped=[]
    for group,case in all_cases(fixture):
        if case['expected']['kind']!='PRIVATE_RETURN' or any(x is None for x in case['before']):
            skipped.append(case['id']); continue
        actual=compare(function,case['before'],case['lengths'])
        assert actual['status']==case['expected']['private_status_u64']
        assert actual['after']==tuple(case['expected'][r+'_after'] for r in ROLES)
        rows.append(dict(id=case['id'],before=case['before'],lengths=case['lengths'],
                         raw_shape_probe=case['lengths']!=SIZES,**actual))
    return dict(calls=len(rows),raw_shape_calls=sum(r['raw_shape_probe'] for r in rows),
                omitted_mathematical_cases=skipped,rows=rows)


def linux_comparisons(function,fixture,trace):
    """Actual HIA and actual host Linux each retain their own preceding state."""
    assert sys.platform=='linux' and platform.machine()=='x86_64'
    libc=C.CDLL(None,use_errno=True); syscall=libc.syscall
    syscall.restype=C.c_long; syscall.argtypes=[C.c_long,C.c_uint64]
    seed=fixture['seed']; owner=pack(seed['owner_words_u64_le']); request=pack(seed['request_words_u64_le'])
    buffers=tuple(Buffer(x) for x in (request,owner,bytes.fromhex(seed['output_hex'])))
    saved=int(syscall(95,18)); assert 0<=saved<=511
    masks=list(range(65536))+[1<<31,(1<<31)+511,(1<<32)-1,1<<32,(1<<32)+18,
        1<<63,(1<<63)+511,MASK,MASK-1,MASK-511,MASK-512,0,18,511]
    previous_linux=18; decisions=Counter()
    try:
        for index,raw in enumerate(masks):
            request=put(put(request,32,word(owner,32)),40,raw); buffers[0].replace(request)
            before=(request,owner,buffers[2].snapshot()); actual=compare(function,before,buffers=buffers)
            old=int(syscall(95,raw)); assert old==previous_linux and 0<=old<=511
            assert actual['status']==0 and word(actual['after'][2],0)==old
            assert word(actual['after'][1],40)==(raw&511)
            previous_linux=raw&511; owner=actual['after'][1]; decisions[actual['decision']]+=1
            trace.write(json.dumps(encoded(dict(id=index,raw_u64=raw,linux_old=old,before=before,native=actual)),sort_keys=True)+'\n')
    finally: restored_from=int(syscall(95,saved))
    assert restored_from==previous_linux
    return dict(hia_calls=len(masks),linux_calls=len(masks),setup_restore_calls=2,
                decisions=dict(decisions),retained_state=True,complete_low16=True,
                original_host_umask_restored=True,host_kernel=platform.release(),
                pinned_linux_source_reexecuted=False)


def retained_calls(function,fixture):
    seed=fixture['seed']; request=pack(seed['request_words_u64_le']); owner=pack(seed['owner_words_u64_le'])
    buffers=tuple(Buffer(x) for x in (request,owner,bytes.fromhex(seed['output_hex'])))
    rows=[]
    actions=[('A-change',1,0),('B-stale',1,511),('B-retry',2,511),('A-stale',2,18),
        ('A-current',3,18),('B-same',4,(1<<32)+18),('B-change',4,511),('A-same',5,MASK),('A-zero',5,0)]
    for label,revision,raw in actions:
        request=put(put(request,32,revision),40,raw); buffers[0].replace(request)
        before=tuple(b.snapshot() for b in buffers)
        rows.append(dict(label=label,before=before,**compare(function,before,buffers=buffers)))
    owner=pack((model.OWNER_MAGIC,1,(1<<63)+17,MASK,MASK-1,18,0x0102030405060708,MASK))
    buffers[1].replace(owner); request=pack((1,95,(1<<63)+17,MASK,MASK-1,511,0,0))
    for label,revision,raw in [('C-to-max',MASK-1,511),('C-max-same',MASK,MASK),
                              ('C-max-change',MASK,0),('C-stale',MASK-1,0)]:
        request=put(put(request,32,revision),40,raw); buffers[0].replace(request)
        before=tuple(b.snapshot() for b in buffers)
        rows.append(dict(label=label,before=before,**compare(function,before,buffers=buffers)))
    return dict(calls=len(rows),retained_allocations=True,caller_initializations=2,rows=rows)


def protected_calls(library_path,fixture):
    libc=C.CDLL(None,use_errno=True); libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int]
    libc.mprotect.restype=C.c_int; page=mmap.PAGESIZE; rows=[]
    groups={'request_format','syscall_number','owner_canonical','binding_full_width','mask_int32','revision_edges'}
    for at_end in (False,True):
        for group,case in all_cases(fixture):
            if group not in groups or case['expected']['kind']!='PRIVATE_RETURN' or any(x is None for x in case['before']): continue
            pid=os.fork()
            if pid==0:
                try:
                    library,function=load_function(library_path); blocks=[]; pointers=[]
                    for raw in case['before']:
                        block=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                        address=C.addressof(C.c_ubyte.from_buffer(block))
                        assert libc.mprotect(address,page,0)==0 and libc.mprotect(address+2*page,page,0)==0
                        pointer=address+(2*page-len(raw) if at_end else page)
                        C.memmove(pointer,raw,len(raw)); blocks.append((block,address)); pointers.append(pointer)
                    assert libc.mprotect(blocks[0][1]+page,page,mmap.PROT_READ)==0
                    refusal=case['expected']['private_status_u64']!=0
                    if refusal or case['expected']['decision']=='unchanged':
                        assert libc.mprotect(blocks[1][1]+page,page,mmap.PROT_READ)==0
                    if refusal: assert libc.mprotect(blocks[2][1]+page,page,0)==0
                    args=[]
                    for pointer,length in zip(pointers,SIZES,strict=True): args.extend((pointer,length))
                    status=int(function(*args))
                    if refusal: assert libc.mprotect(blocks[2][1]+page,page,mmap.PROT_READ)==0
                    after=tuple(C.string_at(p,n) for p,n in zip(pointers,SIZES,strict=True))
                    assert status==case['expected']['private_status_u64']
                    assert after==tuple(case['expected'][r+'_after'] for r in ROLES)
                    os._exit(0)
                except BaseException: os._exit(101)
            _,status=os.waitpid(pid,0)
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(case['id'],at_end,status)
            rows.append(dict(id=case['id'],placement='end' if at_end else 'start',wait_status=status))
    raw=[]; library,function=load_function(library_path)
    for lengths in ((0,0,0),(MASK,64,16),(64,(1<<32)+64,16),(64,64,(1<<63)+16)):
        pid=os.fork()
        if pid==0:
            try: value=int(function(None,lengths[0],None,lengths[1],None,lengths[2])); os._exit(0 if value==model.PRIVATE_EINVAL else 102)
            except BaseException: os._exit(103)
        _,status=os.waitpid(pid,0)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(lengths,status)
        raw.append(dict(lengths=lengths,wait_status=status))
    return dict(allocated_calls=len(rows),raw_shape_calls=len(raw),allocated_rows=rows,raw_rows=raw)


def negative_calls(build,fixture):
    rows=[]
    for name,module in build['modules'].items():
        if name=='correct': continue
        library,function=load_function(module['graph']['linked']['path']); detected=None; calls=0
        for _,case in all_cases(fixture):
            if case['expected']['kind']!='PRIVATE_RETURN' or case['lengths']!=SIZES or any(x is None for x in case['before']): continue
            calls+=1; actual=observe(function,tuple(Buffer(x) for x in case['before']),SIZES)
            wanted=(case['expected']['private_status_u64'],tuple(case['expected'][r+'_after'] for r in ROLES))
            if actual!=wanted:
                detected=dict(case=case['id'],before=case['before'],observed=actual,expected=wanted); break
        assert detected is not None,('undetected compiled variant',name)
        rows.append(dict(name=name,calls=calls,detected=detected,library=module['library']))
    assert len(rows)==6
    return dict(modules=len(rows),calls=sum(x['calls'] for x in rows),rows=rows)


def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--build-report',type=Path); args=parser.parse_args(); output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.fs-umask-owner-native.v1',status='FAIL',mode='native' if args.build_report else 'model-only',
        native_hia_calls=0,actual_linux_calls=0,guest_executions=0,default_runtime_adopted=False,
        full_linux_acceptance='HOLD',source_cases=identity(CASES),test_driver=identity(__file__),model=identity(model.__file__))
    try:
        fixture=json.loads(CASES.read_bytes()); result=literal_model(fixture); save(output/'literal-model.json',result)
        report['literal_model']=dict(cases=result['cases'],kinds=result['kinds'],evidence=identity(output/'literal-model.json'))
        if args.build_report:
            import fs_umask_owner_v1_build_support as native
            build=json.loads(args.build_report.read_bytes()); native.verify(build); report['build_report']=identity(args.build_report)
            path=build['modules']['correct']['graph']['linked']['path']; initial_library=identity(path)
            library,function=load_function(path)
            literal=literal_native(function,fixture); retained=retained_calls(function,fixture)
            protected=protected_calls(path,fixture); negative=negative_calls(build,fixture)
            with gzip.open(output/'linux-comparisons.jsonl.gz','wt',encoding='utf-8') as trace:
                linux=linux_comparisons(function,fixture,trace)
            for name,value in [('literal-native',literal),('retained',retained),('protected',protected),('negative-controls',negative)]:
                save(output/(name+'.json'),value)
                report[name.replace('-','_')]=dict(evidence=identity(output/(name+'.json')),
                    **{k:v for k,v in value.items() if k.endswith('calls') or k=='modules'})
            report['linux_comparisons']=dict(**linux,evidence=identity(output/'linux-comparisons.jsonl.gz'))
            report['native_hia_calls']=literal['calls']+retained['calls']+protected['allocated_calls']+protected['raw_shape_calls']+linux['hia_calls']
            report['incorrect_hia_calls']=negative['calls']; report['actual_linux_calls']=linux['linux_calls']+linux['setup_restore_calls']
            assert identity(path)==initial_library; native.verify(build); report['library']=initial_library
        assert identity(CASES)==report['source_cases'] and identity(model.__file__)==report['model'] and identity(__file__)==report['test_driver']
        report['status']='PASS'
    except BaseException as error: report['error']=repr(error); raise
    finally: save(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','mode','native_hia_calls','actual_linux_calls')}))


if __name__=='__main__': main()
