# SPDX-License-Identifier: GPL-2.0
"""Independent integer model of Linux clock event conversion at the pinned commit."""
U64=(1<<64)-1
U32=(1<<32)-1
EINVAL=U64-21
MINIMUM="native_linux_clockevent_delta2ns_v1"
BOUND="native_linux_cev_delta2ns_v1"

def evaluate(export, values, output_length=16):
    expected=3 if export==MINIMUM else 4 if export==BOUND else None
    if expected is None or len(values)!=expected:
        raise ValueError("unknown export or scalar arity")
    if any(type(value) is not int or not 0<=value<=U64 for value in values):
        raise ValueError("raw scalars must be complete unsigned 64-bit integers")
    if output_length!=16:
        return EINVAL,None
    latch,mult,shift=values[:3]
    mult&=U32
    shift&=U32
    ismax=bool(values[3]) if export==BOUND else False
    if shift>=64:
        return EINVAL,None
    if mult==0:
        mult=1
    # Mathematical overflow predicate, independent of HIA's backward conversion.
    scaled=U64 if latch>(U64>>shift) else latch*(1<<shift)
    rounding=mult-1
    if U64-scaled>rounding and (not ismax or mult<=(1<<shift)):
        scaled+=rounding
    nanoseconds=max(1000,scaled//mult)
    return 0,nanoseconds.to_bytes(8,"little")+mult.to_bytes(8,"little")
