#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary-buffer qualification of the fresh boot fs-mask initializer."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('native initializer qualification requires assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_fs_umask_owner_v1 as transport

EXPORT='native_disk_init_fs_umask_boot_v1'
SIZES=(64,112)
MAX=(1<<64)-1
EINVAL,EBUSY=MAX-21,MAX-15
pack,put,word,identity,save=transport.pack,transport.put,transport.word,transport.identity,transport.save
INITIAL_OWNER=pack((3544415702255487304,1,1,1,1,18,0,0))
INITIAL_ADAPTER=pack((1,1,1,1))+bytes(80)


def expected(before,lengths=SIZES):
    if tuple(lengths)!=SIZES: return EINVAL,tuple(before)
    assert tuple(map(len,before))==SIZES
    if any(any(raw) for raw in before): return EBUSY,tuple(before)
    return 0,(INITIAL_OWNER,INITIAL_ADAPTER)


def cases():
    rows=[dict(id='zero-success',before=(bytes(64),bytes(112)),lengths=SIZES)]
    for role,size in enumerate(SIZES):
        for length in (0,1,size-1,size+1,(1<<32)+size,(1<<63)+size,MAX):
            lengths=list(SIZES); lengths[role]=length
            rows.append(dict(id=f'shape-{role}-{length}',before=(bytes([0xA7])*64,bytes([0xD3])*112),lengths=tuple(lengths)))
    for role,size in enumerate(SIZES):
        for at in range(size):
            for value in (1,128,255):
                before=[bytes(64),bytes(112)]; raw=bytearray(before[role]); raw[at]=value; before[role]=bytes(raw)
                rows.append(dict(id=f'dirty-{role}-{at}-{value}',before=tuple(before),lengths=SIZES))
    rows.extend([dict(id='already-initialized',before=(INITIAL_OWNER,INITIAL_ADAPTER),lengths=SIZES),
                 dict(id='both-nonzero',before=(bytes(range(64)),bytes(range(112))),lengths=SIZES)])
    assert len(rows)==545 and len({r['id'] for r in rows})==len(rows)
    return rows


def load(path):
    library=C.CDLL(str(path)); function=getattr(library,EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*2; function.restype=C.c_uint64
    return library,function


def observe(function,buffers,lengths):
    args=[]
    for buffer,length in zip(buffers,lengths,strict=True): args.extend((buffer.pointer,length))
    status=int(function(*args)); return status,tuple(b.checked() for b in buffers)


def check(function,case,buffers=None):
    before=case['before']; lengths=case.get('lengths',SIZES)
    if buffers is None: buffers=tuple(transport.Buffer(raw) for raw in before)
    assert tuple(b.snapshot() for b in buffers)==before
    actual=observe(function,buffers,lengths); wanted=expected(before,lengths)
    assert actual==wanted,(case['id'],transport.encoded(actual),transport.encoded(wanted))
    return dict(id=case['id'],before=before,lengths=lengths,status=actual[0],after=actual[1])


def retained(function):
    rows=[]
    for lifetime in ('A','B'):
        buffers=tuple(transport.Buffer(bytes(size)) for size in SIZES)
        for step in range(4):
            if step==2:
                buffers[0].replace(put(put(put(buffers[0].snapshot(),32,17),40,511),56,MAX))
            if step==3: buffers[1].replace(put(buffers[1].snapshot(),104,0x0102030405060708))
            before=tuple(b.snapshot() for b in buffers)
            rows.append(check(function,dict(id=f'{lifetime}-{step}',before=before,lengths=SIZES),buffers))
    return dict(calls=len(rows),caller_allocated_lifetimes=2,retained_allocations=True,rows=rows)


def protected(library_path):
    page=mmap.PAGESIZE; libc=C.CDLL(None,use_errno=True)
    libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    inventory={r['id']:r for r in cases()}
    selected=['zero-success','already-initialized','dirty-0-0-1','dirty-0-63-128','dirty-1-0-1','dirty-1-111-255']
    rows=[]
    for side in ('start','end'):
        for name in selected:
            case=inventory[name]; wanted=expected(case['before'])
            pid=os.fork()
            if pid==0:
                try:
                    library,function=load(library_path); blocks=[]; pointers=[]
                    for raw in case['before']:
                        block=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE)
                        address=C.addressof(C.c_ubyte.from_buffer(block))
                        assert libc.mprotect(address,page,0)==0 and libc.mprotect(address+2*page,page,0)==0
                        pointer=address+(page if side=='start' else 2*page-len(raw))
                        C.memmove(pointer,raw,len(raw)); blocks.append(block); pointers.append(pointer)
                        if wanted[0]!=0: assert libc.mprotect(address+page,page,mmap.PROT_READ)==0
                    args=[]
                    for pointer,size in zip(pointers,SIZES,strict=True): args.extend((pointer,size))
                    actual=(int(function(*args)),tuple(C.string_at(p,n) for p,n in zip(pointers,SIZES,strict=True)))
                    assert actual==wanted;os._exit(0)
                except BaseException: os._exit(101)
            _,status=os.waitpid(pid,0);assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(name,side,status)
            rows.append(dict(id=name,placement=side,wait_status=status))
    raw=[]
    for case in cases():
        if case['lengths']==SIZES: continue
        pid=os.fork()
        if pid==0:
            try:
                library,function=load(library_path)
                status=int(function(None,case['lengths'][0],None,case['lengths'][1]))
                os._exit(0 if status==EINVAL else 102)
            except BaseException: os._exit(103)
        _,status=os.waitpid(pid,0);assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(case['id'],status)
        raw.append(dict(id=case['id'],lengths=case['lengths'],wait_status=status))
    return dict(allocated_calls=len(rows),raw_shape_calls=len(raw),allocated_rows=rows,raw_rows=raw)


def negatives(build):
    rows=[]
    for name,module in sorted(build['modules'].items()):
        if name=='correct':continue
        library,function=load(module['library']['path']); detected=None
        for count,case in enumerate(cases(),1):
            actual=observe(function,tuple(transport.Buffer(raw) for raw in case['before']),case['lengths'])
            wanted=expected(case['before'],case['lengths'])
            if actual!=wanted:
                detected=dict(case=case['id'],before=case['before'],lengths=case['lengths'],observed=actual,expected=wanted);break
        assert detected is not None,('undetected compiled initializer control',name)
        rows.append(dict(name=name,calls=count,detected=detected,library=module['library']))
    return dict(modules=len(rows),calls=sum(r['calls'] for r in rows),rows=rows)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-fs-umask-boot-native.v1',status='FAIL',native_init_calls=0,
        incorrect_init_calls=0,guest_executions=0,route_calls=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    try:
        import disk_init_fs_umask_boot_v1_build_support as native
        build=json.loads(args.build_report.read_bytes());native.verify(build)
        report['build_report']=identity(args.build_report);report['test_driver']=identity(__file__)
        path=build['modules']['correct']['library']['path'];report['library']=identity(path)
        library,function=load(path)
        literal=dict(calls=len(cases()),rows=[check(function,case) for case in cases()])
        state=retained(function);guards=protected(path);wrong=negatives(build)
        for name,value in [('literal',literal),('retained',state),('protected',guards),('negative-controls',wrong)]:
            save(output/(name+'.json'),value)
            report[name.replace('-','_')]=dict(evidence=identity(output/(name+'.json')),
                **{k:v for k,v in value.items() if k.endswith('calls') or k=='modules'})
        report['native_init_calls']=literal['calls']+state['calls']+guards['allocated_calls']+guards['raw_shape_calls']
        report['incorrect_init_calls']=wrong['calls']
        assert identity(path)==report['library'];native.verify(build)
        assert identity(__file__)==report['test_driver'];report['status']='PASS'
    except BaseException as error:report['error']=repr(error);raise
    finally:save(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_init_calls','incorrect_init_calls')}))


if __name__=='__main__':main()
