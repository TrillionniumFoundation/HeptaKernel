#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-data supplied-group resource composition over three pinned integer models."""
from __future__ import annotations
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('Group-resource data oracle requires Python without -O or -OO')
TESTS=Path(__file__).resolve().parent
PINS={
    'task_group_accounting_oracle.py':'2ec58b74bcc6c245c1d407e46b9d2a80c757a15652fefa7c80468d282eb5a4bc',
    'task_cputime_values_oracle.py':'9cb447ab0a4b0bbb0f8c8deb7a9076abb1e15dff6a4ac6adec5b9778771d0632',
    'task_rusage_values_oracle.py':'4484745731d9eca668d96055649b8e77cbeb4e81855a0bde2fe8386346560908',
}
for name,digest in PINS.items():
    if hashlib.sha256((TESTS/name).read_bytes()).hexdigest()!=digest:
        raise RuntimeError('Group-resource model dependency identity mismatch: '+name)
sys.path.insert(0,str(TESTS))
import task_group_accounting_oracle as group
import task_cputime_values_oracle as cpu
import task_rusage_values_oracle as usage

MASK=(1<<64)-1
INVALID=(1<<64)-22
WORK_BYTES=480
PUBLIC_BYTES=168

def initial_work(user=0,system=0,*,version=1,seed=0xA7):
    raw=bytearray((seed+73*i)&255 for i in range(WORK_BYTES))
    raw[144:168]=cpu.previous(user,system,version=version)
    return bytes(raw)

def predict(descriptor,leaves,work):
    """Model fixed-source private bytes as well as the public [0,168) contract.

    No HIA evaluator, compiler, generated code or native function is executed.
    Private bytes are scratch; their modeled values are not a public ABI promise.
    """
    if any(type(raw)is not bytes for raw in (descriptor,leaves,work)):
        raise TypeError('Byte records required')
    if len(descriptor)!=64 or len(work)!=WORK_BYTES:
        return INVALID,work,'shape_refused'
    staged=bytearray(work)
    staged[168:192]=work[144:168]
    status,reduced,_=group.predict(descriptor,leaves,bytes(staged[192:320]))
    staged[192:320]=reduced
    if status:
        assert staged[:PUBLIC_BYTES]==work[:PUBLIC_BYTES]
        return status,bytes(staged),'group_refused'
    status,previous,times,_=cpu.evaluate(bytes(staged[192:232]),bytes(staged[168:192]),bytes(staged[320:336]))
    staged[168:192]=previous
    staged[320:336]=times
    if status:
        assert staged[:PUBLIC_BYTES]==work[:PUBLIC_BYTES]
        return status,bytes(staged),'cpu_refused'
    staged[248:264]=times
    resource=bytearray(staged[336:480])
    status=usage.into('snapshot',(bytes(staged[232:320]),),resource)
    staged[336:480]=resource
    if status:
        assert staged[:PUBLIC_BYTES]==work[:PUBLIC_BYTES]
        return status,bytes(staged),'snapshot_refused'
    staged[:144]=resource
    staged[144:168]=previous
    return 0,bytes(staged),'success'

def rusage(work):return struct.unpack('<18Q',work[:144])
def previous(work):return struct.unpack('<3Q',work[144:168])
def adjusted(work):return struct.unpack('<2Q',work[320:336])

def one(user,system,runtime,*,mode=0,page=12,io=1,resources=(0,)*7):
    assert len(resources)==7
    return group.descriptor(1,mode=mode,page=page,io=io),group.leaf(mode=mode,page=page,io=io,
        counters=(user,system,runtime)+tuple(resources))

def self_test():
    rows=[]
    def check(name,desc,leaves,work,kind='success',wanted=None,wanted_previous=None,wanted_cpu=None):
        before=(desc,leaves,work)
        status,after,actual=predict(desc,leaves,work)
        assert actual==kind and status==(0 if kind=='success'else INVALID),(name,status,actual)
        assert before==(desc,leaves,work)
        assert len(after)==len(work)
        if status:
            assert after[:PUBLIC_BYTES]==work[:PUBLIC_BYTES],name
            if kind=='shape_refused':assert after==work,name
        else:
            assert after[:144]==after[336:480]and after[144:168]==after[168:192]
        if wanted is not None:assert rusage(after)==wanted,(name,rusage(after),wanted)
        if wanted_previous is not None:assert previous(after)==wanted_previous,(name,previous(after),wanted_previous)
        if wanted_cpu is not None:assert adjusted(after)==wanted_cpu,(name,adjusted(after),wanted_cpu)
        rows.append(dict(name=name,disposition=actual,status_u64=status,
            input_sha256=[hashlib.sha256(x).hexdigest()for x in before],
            output_sha256=hashlib.sha256(after).hexdigest(),public_unchanged=after[:168]==work[:168],
            public_words=list(rusage(after))if len(after)>=144 else None,
            previous_words=list(previous(after))if len(after)>=168 else None))
        return after

    check('empty_group',group.descriptor(0),b'',initial_work(),wanted=(0,)*18,wanted_previous=(1,0,0),wanted_cpu=(0,0))
    check('empty_precise_keeps_previous_bits',group.descriptor(0,mode=1),b'',initial_work(MASK,MASK),
        wanted=(0,)*18,wanted_previous=(1,MASK,MASK),wanted_cpu=(0,0))
    a=group.leaf(41,1,counters=(1,2,4000000000,17,3,5,513,1025,7,11))
    b=group.leaf(43,2,phase=2,counters=(2,5,6000000000,31,13,17,1023,1535,19,23))
    check('two_tasks_adjust_before_timeval',group.descriptor(2),a+b,initial_work(),
        wanted=(3,0,7,0,124,0,0,0,16,22,0,2,4,0,0,0,26,34),
        wanted_previous=(1,3000000000,7000000000),wanted_cpu=(3000000000,7000000000))
    c=group.leaf(41,1,counters=(0,0,0,0,0,0,256,256,0,0))
    d=group.leaf(43,2,counters=(0,0,0,0,0,0,256,256,0,0))
    check('two_subblock_tasks_floor_before_group_sum',group.descriptor(2),c+d,initial_work(),wanted=(0,)*18)
    desc,leaf=one(0,0,0,resources=(0,0,0,512,512,0,0))
    out=check('one_task_accumulated_block_not_divided_twice',desc,leaf,initial_work())
    assert rusage(out)[11:13]==(1,1)
    for page in (10,12,16,63):
        desc,leaf=one(1,1,2000,page=page,resources=(3,5,7,513,1025,11,13))
        out=check('rss_unit_page'+str(page),desc,leaf,initial_work())
        assert rusage(out)[4]==(3*(1<<(page-10)))&MASK
        assert rusage(out)[8:13]==(5,7,0,1,2)
    for io in (0,1):
        desc,leaf=one(1,1,2000,io=io,resources=(3,5,7,0 if not io else 511,0 if not io else 1025,11,13))
        out=check('io_configuration_'+str(io),desc,leaf,initial_work())
        assert rusage(out)[11:13]==(0,2 if io else 0)
    for name,user,system,runtime,prior,wanted in (
        ('zero_ticks',0,0,120,(80,20),(100,20)),
        ('zero_system',5,0,120,(80,20),(100,20)),
        ('zero_user',0,5,120,(80,20),(80,40)),
        ('system_clamp',99,1,120,(10,90),(30,90)),
        ('user_clamp',1,99,120,(90,10),(90,30)),
        ('ratio_remainder',2,1,10,(0,0),(7,3)),
        ('wide_product',1,(1<<63)-1,MASK,(0,0),(2,MASK-2)),
        ('max_active_total',1,MASK-1,MASK,(0,0),(1,MASK-1)),
        ('stale_ignores_active_sum_overflow',MASK,MASK,99,(80,20),(80,20)),
        ('equal_ignores_active_sum_overflow',MASK,MASK,100,(80,20),(80,20))):
        desc,leaf=one(user,system,runtime)
        check(name,desc,leaf,initial_work(*prior),wanted_previous=(1,*wanted),wanted_cpu=wanted)
    desc,leaf=one(MASK,MASK,0,mode=1)
    out=check('precise_full_signed_bits_and_overflowing_previous',desc,leaf,initial_work(MASK,MASK),
        wanted_previous=(1,MASK,MASK),wanted_cpu=(MASK,MASK))
    assert rusage(out)[:4]==(MASK,999999,MASK,999999)
    desc,leaf=one(1,2,0,mode=1)
    check('precise_can_decrease_while_previous_stays',desc,leaf,initial_work(100,200),
        wanted_previous=(1,100,200),wanted_cpu=(1,2))
    desc,leaf=one(2,1,1001)
    first=check('submicrosecond_first',desc,leaf,initial_work(),wanted_cpu=(668,333))
    desc,leaf=one(2,1,2002)
    second=check('submicrosecond_second',desc,leaf,first,wanted_cpu=(1335,667))
    assert rusage(first)[:4]==(0,0,0,0)and rusage(second)[:4]==(0,1,0,0)
    for name,user,system,runtime,work in (
        ('bad_previous_version',1,1,200,initial_work(80,20,version=0)),
        ('bad_previous_high_version',1,1,200,initial_work(80,20,version=(1<<32)+1)),
        ('overflow_previous',1,1,MASK,initial_work(MASK,1)),
        ('overflow_active',MASK,1,MASK,initial_work())):
        desc,leaf=one(user,system,runtime)
        out=check(name,desc,leaf,work,kind='cpu_refused')
        assert out[192:320]!=work[192:320]and out[144:168]==work[144:168]
    for index,case in enumerate(group.cases()):
        if case['expected_status']==0 or len(case['before'])!=128:continue
        desc,leaves=case['descriptor'],case['leaves']
        kind='shape_refused'if len(desc)!=64 else 'group_refused'
        check('group_'+case['name'],desc,leaves,initial_work(seed=index),kind=kind)
    valid_desc,valid_leaves=one(1,1,200)
    for index,size in ((0,0),(0,63),(0,65),(2,0),(2,479),(2,481)):
        args=[valid_desc,valid_leaves,initial_work()];args[index]=bytes(size)
        check('fixed_shape_'+str(index)+'_'+str(size),*args,kind='shape_refused')
    priority_desc=group.changed(valid_desc,0,0)
    check('group_refusal_precedes_invalid_previous',priority_desc,valid_leaves,
        initial_work(version=0),kind='group_refused')
    four=[group.leaf(30+i,400+i,phase=1+i%2,counters=(i+1,i+2,1000*(i+1),i*3,i*5,i*7,513*i,1025*i,i*11,i*13))for i in range(4)]
    wanted_public=None;permutations=0
    for order in itertools.permutations(four):
        status,out,kind=predict(group.descriptor(4),b''.join(order),initial_work())
        assert status==0 and kind=='success'
        if wanted_public is None:wanted_public=out[:168]
        else:assert out[:168]==wanted_public
        permutations+=1
    rng=random.Random(207);work=initial_work();history=[];refusals=0
    for step in range(96):
        _,pu,ps=previous(work);old_total=pu+ps
        runtime=old_total//2 if step%7==0 else old_total+rng.randrange(0,1<<32)
        user=rng.randrange(1,1<<30);system=rng.randrange(1,1<<30)
        records=[
            group.leaf(41,900,sequence=step+1,counters=(user,system,runtime//2,17,step,0,513*step,256*step,step,2*step)),
            group.leaf(43,901,sequence=step+3,phase=2,counters=(user+1,system+1,runtime-runtime//2,31,2*step,step,1025*step,511*step,3*step,step))]
        valid=(step%5)!=0
        if not valid:records[1]=group.changed(records[1],5,9002)
        desc=group.descriptor(2);before=work
        status,work,kind=predict(desc,b''.join(records),work)
        if valid:
            assert status==0 and kind=='success'
            _,u,s=previous(work)
            assert u>=pu and s>=ps and u+s==max(old_total,runtime)
            assert adjusted(work)==(u,s)
            assert rusage(work)[11:13]==((513*step//512+1025*step//512)&MASK,(256*step//512+511*step//512)&MASK)
        else:
            assert status==INVALID and kind=='group_refused'and work[:168]==before[:168]
            refusals+=1
        history.append(dict(step=step,disposition=kind,status_u64=status,
            before_sha256=hashlib.sha256(before).hexdigest(),after_sha256=hashlib.sha256(work).hexdigest(),
            previous=list(previous(work))))
    return dict(schema='heptakernel.group-resource207-data-model.v1',status='PURE_DATA_PASS_NATIVE_PENDING',
        cases=rows,case_count=len(rows),successes=sum(r['status_u64']==0 for r in rows),
        refusals=sum(r['status_u64']!=0 for r in rows),permutations=permutations,
        mixed_history_calls=len(history),mixed_history_refusals=refusals,mixed_history=history,
        dependencies=PINS,model_only_shape_cases_are_not_native_fixtures=True,
        raw88_never_renormalized=True,public168_commit_after_all_three_zero=True,
        HIA_compiler_invocations=0,HIA_execution=0,native_entries=0,
        real_group_sampling=False,concurrent_publication_atomic=False,syscall_complete=False,
        full_linux_acceptance='HOLD')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args();result=self_test()
    raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('xb')as out:out.write(raw)
    if args.report.read_bytes()!=raw:raise RuntimeError('Report readback mismatch')
    print(json.dumps({k:result[k]for k in ('status','case_count','successes','refusals','permutations',
        'mixed_history_calls','mixed_history_refusals','native_entries')},sort_keys=True))
if __name__=='__main__':main()
