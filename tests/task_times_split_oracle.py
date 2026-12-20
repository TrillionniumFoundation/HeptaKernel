#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent-shaped models for supplied TMS and elapsed projections."""
import struct
import task_times_values_oracle as original

MASK=original.MASK
INVALID=original.INVALID
HZ_VALUES=original.HZ_VALUES
SHAPES={"tms":(40,32),"elapsed":(24,8),"project":(56,40)}

def tms(user=0,system=0,child_user=0,child_system=0,*,version=1):
    words=(version,user,system,child_user,child_system)
    assert all(type(v)is int and 0<=v<=MASK for v in words)
    return struct.pack("<5Q",*words)

def elapsed(jiffies=0,hz=100,*,version=1):
    words=(version,jiffies,hz)
    assert all(type(v)is int and 0<=v<=MASK for v in words)
    return struct.pack("<3Q",*words)

def split(combined):
    assert type(combined)is bytes and len(combined)==56
    version,user,system,child_user,child_system,jiffies,hz=struct.unpack("<7Q",combined)
    return tms(user,system,child_user,child_system,version=version),elapsed(jiffies,hz,version=version)

def evaluate(operation,snapshot,output,logical_lengths=None):
    assert operation in SHAPES and type(snapshot)is bytes and type(output)is bytes
    lengths=(len(snapshot),len(output))if logical_lengths is None else tuple(logical_lengths)
    assert len(lengths)==2 and all(type(n)is int and 0<=n<=MASK for n in lengths)
    if operation=="project":
        return original.evaluate(snapshot,output,lengths)
    if lengths!=SHAPES[operation]:
        return INVALID,output,"refused"
    assert (len(snapshot),len(output))==SHAPES[operation]
    if operation=="tms":
        version,*nanoseconds=struct.unpack("<5Q",snapshot)
        if version!=1:return INVALID,output,"refused"
        return 0,struct.pack("<4Q",*(v//10_000_000 for v in nanoseconds)),"projected"
    version,jiffies,hz=struct.unpack("<3Q",snapshot)
    if version!=1 or hz not in HZ_VALUES:
        return INVALID,output,"refused"
    tick=(1_000_000_000+hz//2)//hz
    value=jiffies if hz==100 else ((jiffies*tick)&MASK)//10_000_000
    return 0,struct.pack("<Q",value),"projected"
