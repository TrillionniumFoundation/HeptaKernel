# SPDX-License-Identifier: GPL-2.0
"""Deterministic branch, word-width, saturation, rounding and view-shape corpus."""
U64=(1<<64)-1
U32=(1<<32)-1
MINIMUM="native_linux_clockevent_delta2ns_v1"
BOUND="native_linux_cev_delta2ns_v1"

def cases():
    rows=[]
    def add(label, export, values, length=16):
        rows.append({"id":label,"export":export,"values":list(values),"output_length":length})
    latches=(0,1,2,999,1000,1001,1<<16,1<<31,U32,1<<32,(1<<63)-1,1<<63,U64-2,U64-1,U64)
    multipliers=(0,1,2,3,7,1000,1<<31,U32)
    shifts=(0,1,5,10,31,32,62,63,64,U32)
    for li,latch in enumerate(latches):
        for mi,mult in enumerate(multipliers):
            for si,shift in enumerate(shifts):
                add(f"grid-min-{li}-{mi}-{si}",MINIMUM,(latch,mult,shift))
                for bi,ismax in enumerate((0,1,U64)):
                    add(f"grid-bound-{li}-{mi}-{si}-{bi}",BOUND,(latch,mult,shift,ismax))
    for shift in range(64):
        overflow_limit=U64>>shift
        candidates=sorted({max(0,overflow_limit-1),overflow_limit,min(U64,overflow_limit+1)})
        threshold=1<<shift
        mults=sorted({min(U32,max(0,threshold-1)),min(U32,threshold),min(U32,threshold+1)})
        for li,latch in enumerate(candidates):
            for mi,mult in enumerate(mults):
                add(f"threshold-min-{shift}-{li}-{mi}",MINIMUM,(latch,mult,shift))
                for ismax in (0,1):
                    add(f"threshold-bound-{shift}-{li}-{mi}-{ismax}",BOUND,(latch,mult,shift,ismax))
    for mult in (2,3,7,1000,U32):
        rnd=mult-1
        for delta in (-1,0,1):
            latch=U64-rnd+delta
            add(f"strict-min-{mult}-{delta}",MINIMUM,(latch,mult,0))
            for ismax in (0,1):
                add(f"strict-bound-{mult}-{delta}-{ismax}",BOUND,(latch,mult,0,ismax))
    for raw_bool in (0,1,2,1<<32,1<<63,U64):
        add(f"bool-normalization-{raw_bool}",BOUND,(7001,7,0,raw_bool))
    for shift in (0,1,31,63,64,U32):
        for mult in (0,1,3,1000,U32):
            for high in (1,1<<31,U32):
                raw_mult=(high<<32)|mult
                raw_shift=(high<<32)|shift
                add(f"alias-min-{shift}-{mult}-{high}",MINIMUM,(U64-2,raw_mult,raw_shift))
                add(f"alias-bound-{shift}-{mult}-{high}",BOUND,(U64-2,raw_mult,raw_shift,1<<32))
    for length in (0,1,7,8,15,17,24,31,32,33):
        for latch,mult,shift in ((0,0,0),(7001,7,0),(U64,0,64),(U64,U64,U64)):
            add(f"shape-min-{length}-{latch}-{mult}-{shift}",MINIMUM,(latch,mult,shift),length)
            add(f"shape-bound-{length}-{latch}-{mult}-{shift}",BOUND,(latch,mult,shift,U64),length)
    value=0x39d874aaf16e2c05
    for index in range(512):
        value=(value*6364136223846793005+1442695040888963407)&U64
        latch=value
        value=(value*6364136223846793005+1442695040888963407)&U64
        mult=value
        value=(value*6364136223846793005+1442695040888963407)&U64
        shift=((value>>32)<<32)|(value%65)
        add(f"deterministic-min-{index}",MINIMUM,(latch,mult,shift))
        add(f"deterministic-bound-{index}",BOUND,(latch,mult,shift,value))
    return rows
