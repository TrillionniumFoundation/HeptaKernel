#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent unbounded-integer fixed-epoch femtosecond conversion oracle."""
from __future__ import annotations
import random,struct
MAX=18446744073709551615
D=1000000
P_MAX=100000000
NAMES=("convert",)
SIZES={"convert":(40,32)}
PARAMETERS={"convert":("readbuf","mutbuf")}
CANARY=bytes((31+47*i)&255 for i in range(32))
def pack(values):
    assert all(type(v) is int and 0<=v<=MAX for v in values)
    return struct.pack("<"+"Q"*len(values),*values)
def words(raw):
    assert len(raw)%8==0
    return list(struct.unpack("<"+"Q"*(len(raw)//8),raw))
def request(cycles=123456789,epoch=17,period=10000000,version=1,reserved=0):
    return pack([version,cycles,epoch,period,reserved])
def changed(raw,word,value):
    values=words(raw);values[word]=value;return pack(values)
def predict(name,roots,declared=None):
    roots=tuple(roots)
    assert name=="convert" and len(roots)==2
    if declared is None:declared=tuple(map(len,roots))
    if tuple(declared)!=(40,32):return 1,roots
    assert tuple(map(len,roots))==(40,32)
    version,cycles,epoch,period,reserved=words(roots[0])
    if version!=1 or reserved!=0:return 2,roots
    if not 1<=period<=P_MAX:return 3,roots
    if cycles<epoch:return 4,roots
    delta=cycles-epoch
    # This oracle never implements the HIA quotient/split multiplication algorithm.
    exact_fs=delta*period
    ns,remainder=divmod(exact_fs,D)
    if ns>MAX:return 5,roots
    assert exact_fs==ns*D+remainder and 0<=remainder<D
    return 0,(roots[0],pack([ns,remainder,delta,period]))

def cases():
    result=[]
    def add(label,req,output=CANARY,declared=(40,32)):
        status,_=predict("convert",(req,output),declared)
        result.append(dict(label=label,entry="convert",roots=(req,output),
                           declared=declared,status=status))
    periods=(1,2,3,10,999,333333,999999,D,D+1,1234567,10000000,P_MAX-1,P_MAX)
    deltas=(0,1,2,3,D-1,D,D+1,(1<<32)-1,1<<32,(1<<53)+1,(1<<63)-1,1<<63,MAX)
    for p in periods:
        for delta in deltas:
            add(f"fullwidth-delta{delta}-period{p}",request(delta,0,p))
    for epoch in (1,(1<<32)+19,(1<<63)+317,MAX-7,MAX):
        for delta in sorted({0,1,2,7,(1<<32)+1,MAX-epoch}):
            if delta<=MAX-epoch:
                add(f"epoch{epoch}-delta{delta}",request(epoch+delta,epoch,999999))
    for p in periods:
        threshold=((MAX+1)*D-1)//p
        for delta in sorted({max(0,threshold-1),threshold,threshold+1}):
            if delta<=MAX:
                add(f"ns-limit-p{p}-delta{delta}",request(delta,0,p))
        if p>D:
            q=MAX//p
            high_overflow=(q+1)*D
            assert high_overflow<=MAX
            add(f"whole-product-overflow-p{p}",request(high_overflow,0,p))
            # q*p fits, while adding the fractional quotient overflows.
            low_min=((MAX%p+1)*D+p-1)//p
            assert 0<=low_min<D and q*D+low_min<=MAX
            add(f"final-add-overflow-p{p}",request(q*D+low_min,0,p))
    for p in (0,P_MAX+1,(1<<32)+1,(1<<32)+P_MAX,1<<63,MAX):
        add(f"bad-period-{p}",request(100,100,p))
    for cycles,epoch in ((0,1),(1,2),(6,(1<<32)+4),((1<<63)-1,1<<63),(MAX-1,MAX)):
        add(f"before-epoch-{cycles}-{epoch}",request(cycles,epoch,1))
    add("fullwidth-low32-would-look-backward",request((1<<32)+6,8,1))
    add("fullwidth-low32-equal",request(MAX,MAX-(1<<32),1))
    for version in (0,2,(1<<32)+1,MAX):
        add(f"bad-version-{version}",request(version=version))
    for reserved in (1,1<<32,1<<63,MAX):
        add(f"bad-reserved-{reserved}",request(reserved=reserved))
    for root,expected in enumerate((40,32)):
        for declared in (0,1,expected-1,expected+1,(1<<32)+expected,MAX):
            sizes=[40,32];sizes[root]=declared
            add(f"shape-{root}-{declared}",request(),declared=tuple(sizes))
    add("bad-request-priority",request(0,1,0,version=0))
    add("period-before-chronology",request(0,1,0))
    add("chronology-before-arithmetic",request(0,MAX,P_MAX))
    # Same low32 values must not make invalid full-width fields admissible.
    add("period-high32-alias-valid",request(123,0,(1<<32)+999999))
    rng=random.Random(0x485045544E5331)
    for index in range(128):
        p=rng.randrange(1,P_MAX+1)
        bound=min(MAX,((MAX+1)*D-1)//p)
        if index%4==0:
            delta=rng.randrange(1<<64)
        else:
            delta=rng.randrange(bound+1)
        epoch=rng.randrange(MAX-delta+1)
        add(f"seeded-exact-product-{index}",request(epoch+delta,epoch,p))
    assert len({r["label"] for r in result})==len(result)
    assert {r["status"] for r in result}==set(range(6))
    # Literal calibration values independently expose sub-ns accumulation loss.
    assert words(predict("convert",(request(4,0,333333),CANARY))[1][1])==[1,333332,4,333333]
    assert words(predict("convert",(request(MAX,0,D),CANARY))[1][1])==[MAX,0,MAX,D]
    return result

def histories():
    plans=[]
    for period in (1,333333,999999,P_MAX):
        epoch=(1<<63)+317
        initial={"request":request(epoch,epoch,period),"output":CANARY}
        steps=[]
        output=CANARY
        for index,delta in enumerate((0,1,2,3,4,5,D-1,D,D+1,(1<<32)+7)):
            req=request(epoch+delta,epoch,period)
            label=f"fixed-epoch-p{period}-sample{index}"
            steps.append((label,"convert",("request","output"),{"request":req}))
            status,after=predict("convert",(req,output));assert status==0;output=after[1]
            if index==3:
                bad=request(epoch+delta,epoch,0)
                steps.append((f"fixed-epoch-p{period}-bad-period","convert",("request","output"),{"request":bad}))
                assert predict("convert",(bad,output))==(3,(bad,output))
            if index==6:
                bad=request(epoch-1,epoch,period)
                steps.append((f"fixed-epoch-p{period}-before-epoch","convert",("request","output"),{"request":bad}))
                assert predict("convert",(bad,output))==(4,(bad,output))
        plans.append(dict(name=f"fixed-epoch-p{period}",initial=initial,steps=steps,final_output=output))
    # Output is replaced by absolute conversion, never used as an accumulator.
    plan=dict(name="full-u64-output-lifetime",
              initial={"request":request(0,0,D),"output":CANARY},steps=[])
    output=CANARY
    for index,req in enumerate((request(MAX,0,D),request(MAX,0,P_MAX),
                               request(MAX,MAX,1),request(MAX,MAX-7,P_MAX))):
        plan["steps"].append((f"full-u64-output-step{index}","convert",("request","output"),{"request":req}))
        status,after=predict("convert",(req,output));output=after[1]
        assert status==(5 if index==1 else 0)
    plan["final_output"]=output;plans.append(plan)
    return plans

if __name__=="__main__":
    import json
    c=cases();h=histories()
    print(json.dumps(dict(status="REFERENCE_PASS",ordinary_cases=len(c),
       retained_calls=sum(len(p["steps"]) for p in h),histories=len(h),native_calls=0),sort_keys=True))
