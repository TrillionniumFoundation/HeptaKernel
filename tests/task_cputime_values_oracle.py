#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent exact-integer CPU accounting value oracle; never executes HIA."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('CPU-time data oracle requires Python without -O or -OO')

MASK=(1<<64)-1
INVALID=MASK-21


def words(raw,count):
    if type(raw)is not bytes or len(raw)!=8*count:raise ValueError('record shape')
    return struct.unpack('<'+str(count)+'Q',raw)


def current(user,system,runtime,*,native=False,version=1):
    return struct.pack('<5Q',version,int(native),user,system,runtime)


def previous(user,system,*,version=1):return struct.pack('<3Q',version,user,system)


def evaluate(sample,prior,out):
    """Return code, new previous bytes, new output bytes, and disposition."""
    try:
        version,mode,user,system,runtime=words(sample,5)
        old_version,old_user,old_system=words(prior,3)
        words(out,2)
        if version!=1 or old_version!=1 or mode not in (0,1):raise ValueError('header')
        if mode:
            return 0,prior,struct.pack('<2Q',user,system),'precise'
        old_total=old_user+old_system
        if old_total>MASK:raise ValueError('incoherent previous total')
        if old_total>=runtime:
            return 0,prior,struct.pack('<2Q',old_user,old_system),'retained'
        if system==0:
            proposed=0
        elif user==0:
            proposed=runtime
        else:
            total=user+system
            if total>MASK:raise ValueError('incoherent active tick total')
            proposed=system*runtime//total
        adjusted_system=max(proposed,old_system)
        adjusted_user=runtime-adjusted_system
        if adjusted_user<old_user:
            adjusted_user=old_user
            adjusted_system=runtime-adjusted_user
        assert 0<=adjusted_user<=MASK and 0<=adjusted_system<=MASK
        assert adjusted_user>=old_user and adjusted_system>=old_system
        assert adjusted_user+adjusted_system==runtime
        return 0,previous(adjusted_user,adjusted_system),struct.pack('<2Q',adjusted_user,adjusted_system),'updated'
    except ValueError:
        return INVALID,prior,out,'refused'


def quotient_recurrence(a,b,d):
    """Data-only expression check of the HIA recurrence against big integers."""
    assert 0<a<d<=MASK and 0<=b<=MASK
    q=r=prefix=0
    for i in range(64):
        bit=(b>>(63-i))&1
        gap=d-r
        if r>=gap:r-=gap;carry=1
        else:r+=r;carry=0
        if bit:
            gap=d-a
            if r>=gap:r-=gap;carry+=1
            else:r+=a
        q=2*q+carry
        prefix=2*prefix+bit
        assert 0<=r<d and 0<=q<=prefix<=MASK
        assert a*prefix==q*d+r
    assert q==a*b//d and r==a*b%d
    return q


def self_test():
    rows=[];poison=b'\xa5'*16
    def check(name,sample,prior,expected,expected_previous=None):
        result=evaluate(sample,prior,poison)
        assert result[0]==0 and words(result[2],2)==expected,(name,result,expected)
        if expected_previous is not None:assert result[1]==expected_previous,name
        rows.append(dict(name=name,status='PASS',output=list(expected),disposition=result[3]))
    check('precise_ignores_runtime_and_previous_sum',current(MASK,MASK,0,native=True),
          previous(MASK,MASK),(MASK,MASK),previous(MASK,MASK))
    check('stale_retains_previous',current(999,1,99),previous(80,20),(80,20),previous(80,20))
    check('equal_runtime_retains_previous',current(999,1,100),previous(80,20),(80,20),previous(80,20))
    check('stale_does_not_use_wrapping_current_total',current(MASK,MASK,100),previous(80,20),
          (80,20),previous(80,20))
    check('zero_ticks_assign_user',current(0,0,100),previous(0,0),(100,0))
    check('zero_system_still_clamps_previous',current(5,0,120),previous(80,20),(100,20))
    check('zero_user_still_clamps_previous',current(0,5,120),previous(80,20),(80,40))
    check('ratio_with_exact_product',current(3,7,100),previous(0,0),(30,70))
    check('ratio_floor_remainder',current(2,1,10),previous(0,0),(7,3))
    check('system_monotonic_clamp',current(99,1,120),previous(10,90),(30,90))
    check('user_monotonic_clamp',current(1,99,120),previous(90,10),(90,30))
    check('wide_product_no_low64_truncation',current(1,(1<<63)-1,MASK),previous(0,0),
          (2,MASK-2))
    check('maximum_total',current(1,MASK-1,MASK),previous(0,0),(1,MASK-1))
    check('maximum_previous_retains',current(1,1,0),previous(1,MASK-1),
          (1,MASK-1),previous(1,MASK-1))
    bad=[('sample_version',current(1,1,1,version=0),previous(0,0),poison),
         ('previous_version',current(1,1,1),previous(0,0,version=0),poison),
         ('mode',struct.pack('<5Q',1,2,1,1,1),previous(0,0),poison),
         ('previous_total',current(1,1,MASK),previous(MASK,1),poison),
         ('active_current_total',current(MASK,1,MASK),previous(0,0),poison)]
    for size in (0,39,41):bad.append(('sample_size_'+str(size),bytes(size),previous(0,0),poison))
    for size in (0,23,25):bad.append(('previous_size_'+str(size),current(1,1,1),bytes(size),poison))
    for size in (0,15,17):bad.append(('output_size_'+str(size),current(1,1,1),previous(0,0),bytes(size)))
    for name,sample,prior,out in bad:
        result=evaluate(sample,prior,out)
        assert result==(INVALID,prior,out,'refused'),name
        rows.append(dict(name=name,status='PASS',refusal_preserves_previous_and_output=True))
    rng=random.Random(156);quotients=0
    boundaries=(2,3,1<<32,(1<<32)+1,1<<63,(1<<63)+1,MASK)
    for d in boundaries:
        for a in sorted({1,d//2,d-1}):
            for b in (0,1,(1<<32)-1,1<<63,MASK):
                assert quotient_recurrence(a,b,d)==a*b//d;quotients+=1
    for _ in range(512):
        d=rng.randrange(2,MASK+1);a=rng.randrange(1,d);b=rng.getrandbits(64)
        assert quotient_recurrence(a,b,d)==a*b//d;quotients+=1
    sequences=0;transitions=0
    for _ in range(64):
        prior=previous(0,0);runtime=0
        for step in range(32):
            runtime+=rng.randrange(0,1<<40)
            total=rng.randrange(1,MASK+1);system=rng.randrange(total+1);user=total-system
            sample=current(user,system,runtime)
            status,new,out,kind=evaluate(sample,prior,poison)
            assert status==0
            _,pu,ps=words(prior,3);u,s=words(out,2)
            assert u>=pu and s>=ps and u+s==runtime
            if kind=='updated':assert words(new,3)==(1,u,s)
            prior=new;transitions+=1
        sequences+=1
    return dict(schema='heptakernel.task-cputime-values-data-oracle.v1',
                status='PURE_DATA_PASS_HIA_EXECUTION_PENDING',cases=rows,case_count=len(rows),
                exact_quotient_checks=quotients,monotonic_sequences=sequences,transitions=transitions,
                HIA_compiler_invocations=0,HIA_executions=0,native_entries=0,
                real_accounting_sampled=False,locking_implemented=False,syscall_complete=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args();result=self_test();raw=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('xb')as stream:stream.write(raw)
    print(json.dumps(dict(status=result['status'],case_count=result['case_count'],
        exact_quotient_checks=result['exact_quotient_checks'],transitions=result['transitions'],
        sha256=hashlib.sha256(raw).hexdigest()),sort_keys=True))

if __name__=='__main__':main()
