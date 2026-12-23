# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer projection of pinned Linux nsecs_to_jiffies64."""
from __future__ import annotations

U64_MASK=(1<<64)-1
U32_MASK=(1<<32)-1
EINVAL=(1<<64)-22
ENTRY="native_linux_nsecs_to_jiffies64_hz_v1"
ALIAS="native_linux_nsecs_to_jiffies_hz_v1"
EXPORTS=(ENTRY,ALIAS)

def reference(raw_ns:int,raw_hz:int,output_length:int=8):
    """Return (status, value or None); all multiplication uses C u64 width."""
    if type(raw_ns) is not int or type(raw_hz) is not int:
        raise TypeError("raw arguments must be integers")
    if not 0<=raw_ns<=U64_MASK or not 0<=raw_hz<=U64_MASK:
        raise ValueError("raw arguments must be u64")
    if output_length!=8:
        return EINVAL,None
    hz=raw_hz & U32_MASK
    if hz<12 or hz>=12288:
        return EINVAL,None
    if 1000000000 % hz==0:
        result=raw_ns//(1000000000//hz)
    elif hz % 512==0:
        result=((raw_ns*hz)&U64_MASK)//512//1953125
    else:
        divisor=(9000000000+hz//2)//hz
        result=((raw_ns*9)&U64_MASK)//divisor
    return 0,result

def expected_bytes(raw_ns:int,raw_hz:int,output_length:int=8):
    status,value=reference(raw_ns,raw_hz,output_length)
    return status,None if value is None else value.to_bytes(8,"little")
