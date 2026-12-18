#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Data-only composition of pinned CPU and resource value oracles."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('Adjusted-resource oracle requires Python without -O or -OO')
TESTS=Path(__file__).resolve().parent
PINS={
    'task_cputime_values_oracle.py':'9cb447ab0a4b0bbb0f8c8deb7a9076abb1e15dff6a4ac6adec5b9778771d0632',
    'task_rusage_values_oracle.py':'4484745731d9eca668d96055649b8e77cbeb4e81855a0bde2fe8386346560908',
}
for name,want in PINS.items():
    if hashlib.sha256((TESTS/name).read_bytes()).hexdigest()!=want:
        raise RuntimeError('Adjusted-resource oracle dependency mismatch: '+name)
sys.path.insert(0,str(TESTS))
import task_cputime_values_oracle as cpu
import task_rusage_values_oracle as usage

MASK=(1<<64)-1
INVALID=(1<<64)-22

def initial_work(user=0,system=0,*,seed=0xA5,previous_version=1):
    raw=bytearray((seed+29*i)&255 for i in range(536))
    raw[144:168]=cpu.previous(user,system,version=previous_version)
    return bytes(raw)

def evaluate(current,sample,work):
    """Status and fixed-source byte expectations; public contract is [0,168).

    Private bytes are also modeled for this fixed source. No generated code,
    compiler, HIA evaluator or native function is executed by this oracle.
    """
    if any(type(raw)is not bytes for raw in (current,sample,work)):
        raise TypeError('Byte records required')
    if tuple(map(len,(current,sample,work)))!=(40,96,536):
        return INVALID,work,'shape_refused'
    staged=bytearray(work)
    staged[168:192]=work[144:168];staged[208:304]=sample
    status,previous,times,_=cpu.evaluate(current,bytes(staged[168:192]),bytes(staged[192:208]))
    staged[168:192]=previous;staged[192:208]=times
    if status:
        assert staged[:168]==work[:168]
        return status,bytes(staged),'cpu_refused'
    staged[232:248]=times
    raw=bytearray(staged[304:392])
    status=usage.into('normalize',(bytes(staged[208:304]),),raw);staged[304:392]=raw
    if status:
        assert staged[:168]==work[:168]
        return status,bytes(staged),'normalize_refused'
    snapshot=bytearray(staged[392:536])
    status=usage.into('snapshot',(bytes(raw),),snapshot);staged[392:536]=snapshot
    if status:
        assert staged[:168]==work[:168]
        return status,bytes(staged),'snapshot_refused'
    staged[:144]=snapshot;staged[144:168]=previous
    return 0,bytes(staged),'success'

def native_words(work):return struct.unpack('<18Q',work[:144])
def raw_cpu(work):return struct.unpack('<2Q',work[320:336])

def self_test():
    rows=[]
    def success(name,current,sample,work,expected_words=None,expected_previous=None):
        status,out,kind=evaluate(current,sample,work)
        assert status==0 and kind=='success'
        if expected_words is not None:assert native_words(out)==expected_words,(name,native_words(out))
        if expected_previous is not None:assert out[144:168]==expected_previous,name
        rows.append(dict(name=name,status='PASS',native_words=list(native_words(out)),
                         previous=list(struct.unpack('<3Q',out[144:168]))))
        return out
    sample=usage.make_sample(utime_ns=MASK,stime_ns=MASK-1,maxrss_pages=17,
        minflt=3,majflt=5,read_bytes=513,write_bytes=1025,nvcsw=7,nivcsw=11)
    success('all_fields_with_sample_cpu_poison',cpu.current(3,7,10000000000),sample,initial_work(),
            (3,0,7,0,68,0,0,0,3,5,0,1,2,0,0,0,7,11),cpu.previous(3000000000,7000000000))
    for enabled in (0,1):
        out=success('per_task_io_'+str(enabled),cpu.current(1,1,2000),
            usage.make_sample(enabled=enabled,read_bytes=511,write_bytes=1025),initial_work())
        assert native_words(out)[11:13]==(0,2 if enabled else 0)
    for page in (10,12,16,63):
        out=success('page_'+str(page),cpu.current(1,1,2000),usage.make_sample(page=page,maxrss_pages=3),initial_work())
        assert native_words(out)[4]==(3*(1<<(page-10)))&MASK
    out=success('precise_signed_time_projection',cpu.current(MASK,MASK,0,native=True),
        usage.make_sample(),initial_work(MASK,MASK),expected_previous=cpu.previous(MASK,MASK))
    assert native_words(out)[:4]==(MASK,999999,MASK,999999)
    out=success('precise_can_decrease',cpu.current(1,2,0,native=True),usage.make_sample(),
                initial_work(100,200),expected_previous=cpu.previous(100,200))
    assert raw_cpu(out)==(1,2)
    for runtime in (99,100):
        out=success('stale_equal_'+str(runtime),cpu.current(MASK,MASK,runtime),
            usage.make_sample(),initial_work(80,20),expected_previous=cpu.previous(80,20))
        assert raw_cpu(out)==(80,20)
    for user,system,wanted in ((0,0,(100,20)),(5,0,(100,20)),(0,5,(80,40)),(99,1,(100,20)),(1,99,(80,40))):
        out=success('branch_'+str(user)+'_'+str(system),cpu.current(user,system,120),
            usage.make_sample(),initial_work(80,20),expected_previous=cpu.previous(*wanted))
        assert raw_cpu(out)==wanted
    out=success('wide_product',cpu.current(1,(1<<63)-1,MASK),usage.make_sample(),initial_work(),
                expected_previous=cpu.previous(2,MASK-2))
    assert raw_cpu(out)==(2,MASK-2)
    first=success('submicrosecond_first',cpu.current(2,1,1001),usage.make_sample(),initial_work())
    assert native_words(first)[:4]==(0,0,0,0) and raw_cpu(first)==(668,333)
    second=success('submicrosecond_second',cpu.current(2,1,2002),usage.make_sample(),first)
    assert native_words(second)[:4]==(0,1,0,0) and raw_cpu(second)==(1335,667)
    bad=[('cpu_version',cpu.current(1,1,200,version=0),usage.make_sample(),initial_work(80,20),'cpu_refused'),
         ('previous_version',cpu.current(1,1,200),usage.make_sample(),initial_work(80,20,previous_version=0),'cpu_refused'),
         ('mode',struct.pack('<5Q',1,2,1,1,200),usage.make_sample(),initial_work(80,20),'cpu_refused'),
         ('previous_overflow',cpu.current(1,1,MASK),usage.make_sample(),initial_work(MASK,1),'cpu_refused'),
         ('ratio_overflow',cpu.current(MASK,1,MASK),usage.make_sample(),initial_work(),'cpu_refused')]
    for field,values in (('version',(0,2,MASK)),('page',(0,9,64,MASK)),('enabled',(2,MASK))):
        for value in values:bad.append(('sample_'+field+'_'+str(value),cpu.current(1,1,200),
            usage.make_sample(**{field:value}),initial_work(80,20),'normalize_refused'))
    for index,size in ((0,0),(0,39),(0,41),(1,0),(1,95),(1,97),(2,0),(2,535),(2,537)):
        args=[cpu.current(1,1,200),usage.make_sample(),initial_work(80,20)];args[index]=bytes(size)
        bad.append(('shape_'+str(index)+'_'+str(size),*args,'shape_refused'))
    for name,current,sample,work,wanted in bad:
        status,out,kind=evaluate(current,sample,work)
        assert status==INVALID and kind==wanted and out[:168]==work[:168],name
        if kind=='shape_refused':assert out==work,name
        if kind=='normalize_refused':assert out[168:192]==cpu.previous(100,100) and out[144:168]==cpu.previous(80,20)
        rows.append(dict(name=name,status='PASS',disposition=kind,public_prefix_unchanged=True))
    work=initial_work(80,20)
    status,failed,_=evaluate(cpu.current(1,1,200),usage.make_sample(page=9),work)
    assert status==INVALID and failed[:168]==work[:168]
    success('recovery_after_private_adjustment_refusal',cpu.current(1,1,200),usage.make_sample(),failed,
            expected_previous=cpu.previous(100,100))
    rng=random.Random(166);work=initial_work();refusals=0
    for step in range(128):
        _,old_user,old_system=struct.unpack('<3Q',work[144:168]);old_total=old_user+old_system
        runtime=old_total//2 if step%7==0 else old_total+rng.randrange(0,1<<32)
        total=rng.randrange(1,1<<63);system=rng.randrange(total+1);valid=(step%5)!=0
        status,out,kind=evaluate(cpu.current(total-system,system,runtime),usage.make_sample(page=12 if valid else 9),work)
        if valid:
            assert status==0 and kind=='success'
            _,user,system=struct.unpack('<3Q',out[144:168])
            assert user>=old_user and system>=old_system and user+system==max(old_total,runtime)
            assert raw_cpu(out)==(user,system)
        else:
            assert status==INVALID and out[:168]==work[:168];refusals+=1
        work=out
    return dict(schema='heptakernel.rusage-adjusted166-data-oracle.v1',status='PURE_DATA_PASS_NATIVE_PENDING',
        cases=rows,case_count=len(rows),mixed_history_transitions=128,mixed_history_refusals=refusals,
        HIA_compiler_invocations=0,HIA_executions=0,native_entries=0,syscall_complete=False,
        real_accounting_sampled=False,concurrent_publication_atomic=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args();result=self_test();raw=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('xb')as stream:stream.write(raw)
    print(json.dumps(dict(status=result['status'],case_count=result['case_count'],
        mixed_history_transitions=result['mixed_history_transitions'],sha256=hashlib.sha256(raw).hexdigest()),sort_keys=True))

if __name__=='__main__':main()
