#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer and byte oracle for a supplied native tms64 snapshot."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

if not __debug__ or sys.flags.optimize:
    raise RuntimeError('Times data oracle requires Python without -O or -OO')

MASK=(1<<64)-1
INVALID=(1<<64)-22
DIVISOR=10000000

def record(user,system,child_user,child_system,*,version=1,user_hz=100):
    return struct.pack('<6Q',version,user_hz,user,system,child_user,child_system)

def evaluate(incoming,output):
    if len(incoming)!=48 or len(output)!=32:return INVALID,output
    version,rate,*values=struct.unpack('<6Q',incoming)
    if version!=1 or rate!=100:return INVALID,output
    ticks=tuple(value//DIVISOR for value in values)
    assert all(0<=value<1<<63 for value in ticks)
    return 0,struct.pack('<4q',*ticks)

def self_test():
    rows=[]
    def success(label,values,expected=None):
        incoming=record(*values);before=bytes((i*17+len(rows))&255 for i in range(32))
        code,after=evaluate(incoming,before)
        expected=tuple(v//DIVISOR for v in values)if expected is None else expected
        assert code==0 and len(after)==32 and struct.unpack('<4q',after)==expected,label
        for value,quotient in zip(values,expected,strict=True):
            assert quotient*DIVISOR<=value<(quotient+1)*DIVISOR
        rows.append(dict(name=label,input_nanoseconds=list(values),output_clock_ticks=list(expected),status='PASS'))
    success('zero',(0,0,0,0),(0,0,0,0))
    success('adjacent_ticks',(DIVISOR-1,DIVISOR,DIVISOR+1,2*DIVISOR-1),(0,1,1,1))
    success('full_u64',(MASK,1<<63,(1<<63)-1,1<<32))
    for axis in range(4):
        values=[0]*4;values[axis]=MASK-axis*DIVISOR
        success('field_order_'+str(axis),tuple(values))
    for quotient in (1,2,99,100,100000,1<<31,(1<<32)+1,MASK//DIVISOR):
        center=quotient*DIVISOR
        success('quotient_boundary_'+str(quotient),(center-1,center,min(center+1,MASK),min(center+DIVISOR-1,MASK)))
    rng=random.Random(175)
    for i in range(128):success('full_width_random_'+str(i),tuple(rng.getrandbits(64)for _ in range(4)))
    refusals=[]
    for field,values in (('version',(0,2,MASK,(1<<32)+1)),('user_hz',(0,1,99,101,MASK,(1<<32)+100))):
        for value in values:refusals.append((field+'_'+str(value),record(1,2,3,4,**{field:value}),bytes(range(32))))
    for size in (0,47,49):refusals.append(('record_size_'+str(size),bytes(size),bytes(range(32))))
    for size in (0,31,33):refusals.append(('output_size_'+str(size),record(1,2,3,4),bytes(size)))
    for name,incoming,before in refusals:
        code,after=evaluate(incoming,before)
        assert code==INVALID and after==before,name
    # Group values are supplied after aggregation: truncation is not distributive.
    _,combined=evaluate(record(6000000+6000000,0,0,0),bytes(32))
    _,single=evaluate(record(6000000,0,0,0),bytes(32))
    assert struct.unpack('<4q',combined)[0]==1 and struct.unpack('<4q',single)[0]==0
    previous=bytes([0xA5])*32;reuse=[]
    for values in ((MASK,1<<63,1,0),(0,0,0,0),(DIVISOR,2*DIVISOR,3*DIVISOR,4*DIVISOR)):
        code,after=evaluate(record(*values),previous)
        assert code==0 and struct.unpack('<4q',after)==tuple(v//DIVISOR for v in values)
        reuse.append(dict(before_hex=previous.hex(),after_hex=after.hex()));previous=after
    return dict(schema='heptakernel.times175-data-oracle.v1',status='PURE_DATA_PASS_NATIVE_PENDING',
        successful_cases=len(rows),refusal_cases=len(refusals),case_count=len(rows)+len(refusals),
        cases=rows,refusals=[name for name,_,_ in refusals],reuse_transitions=reuse,
        maximum_clock_t=MASK//DIVISOR,all_accepted_outputs_fit_signed_64=True,
        aggregation_before_rounding_example_checked=True,HIA_compiler_invocations=0,
        HIA_executions=0,native_entries=0,real_accounting_sampled=False,times_return_clock_implemented=False,
        compat_32_tms_implemented=False,syscall_complete=False,full_linux_acceptance='HOLD')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--report',required=True,type=Path)
    args=parser.parse_args();result=self_test();raw=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open('xb')as stream:stream.write(raw)
    print(json.dumps(dict(status=result['status'],case_count=result['case_count'],sha256=hashlib.sha256(raw).hexdigest()),sort_keys=True))
if __name__=='__main__':main()
