#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent immutable-clock-domain and exact integer sample oracle."""
from __future__ import annotations
import random,struct
MAX=(1<<64)-1
MAGIC=int.from_bytes(b"HIACLK01","little")
D=1000000
LOW_CAP=0x80862201
NAMES=("init","sample")
SIZES={"init":(16,64,64),"sample":(64,64,128)}
PARAMETERS={name:("readbuf","readbuf","mutbuf") for name in NAMES}
WORK=bytes((29+37*i)&255 for i in range(128))
def pack(values):
    assert all(type(v)is int and 0<=v<=MAX for v in values)
    return struct.pack("<"+"Q"*len(values),*values)
def words(raw):
    assert len(raw)%8==0
    return list(struct.unpack("<"+"Q"*(len(raw)//8),raw))
def changed(raw,word,value):
    values=words(raw);values[word]=value;return pack(values)
def config(incarnation=(1<<63)+19,version=1):return pack([version,incarnation])
def sample(cycles=21,epoch=17,period=333333,count=1,owner=(1<<63)+37,cap=None,configuration=1):
    if cap is None:cap=((period&0xffffffff)<<32)|LOW_CAP
    return pack([cycles,period,epoch,(cycles-epoch)&MAX,count,owner,cap,configuration])
def domain(raw=None,incarnation=(1<<63)+19):
    values=words(sample() if raw is None else raw)
    return pack([MAGIC,1,incarnation,values[5],values[1],values[2],values[6],values[7]])
def common(owner,period,capability,configuration):
    return owner>0 and 1<=period<=100000000 and period==(capability>>32) and bool(capability&8192) and bool(capability&255) and configuration&3==1
def good_sample(raw):
    cycles,period,epoch,elapsed,count,owner,capability,configuration=words(raw)
    return common(owner,period,capability,configuration) and cycles>=epoch and elapsed==cycles-epoch and count>0
def good_domain(raw):
    magic,version,incarnation,owner,period,epoch,capability,configuration=words(raw)
    return magic==MAGIC and version==1 and incarnation>0 and common(owner,period,capability,configuration)
def predict(name,roots,declared=None,*,forced_converter_success_status=0):
    roots=tuple(roots)
    assert name in NAMES and len(roots)==3
    declared=tuple(map(len,roots)) if declared is None else tuple(declared)
    if declared!=SIZES[name]:return 1,roots
    assert tuple(map(len,roots))==SIZES[name]
    if name=="init":
        conf,raw,owner=roots
        if any(owner):return 2,roots
        version,incarnation=words(conf)
        if version!=1 or incarnation==0:return 3,roots
        if not good_sample(raw) or words(raw)[4]!=1:return 5,roots
        return 0,(conf,raw,domain(raw,incarnation))
    owner,raw,work=roots
    if not good_domain(owner):return 4,roots
    if not good_sample(raw):return 5,roots
    state,values=words(owner),words(raw)
    if any(state[a]!=values[b] for a,b in ((3,5),(4,1),(5,2),(6,6),(7,7))):return 6,roots
    cycles,period,epoch,elapsed,count,handle,capability,configuration=values
    request=pack([1,cycles,epoch,period,0])
    # Direct unbounded multiplication/divmod; no quotient/split algorithm.
    ns,remainder=divmod((cycles-epoch)*period,D)
    if ns>MAX:return 7,(owner,raw,request+work[40:])
    converted=pack([ns,remainder,cycles-epoch,period])
    if forced_converter_success_status:
        assert 0<forced_converter_success_status<=MAX
        return 7,(owner,raw,request+converted+work[72:])
    published=pack([state[2],ns,remainder,count])
    return 0,(owner,raw,request+converted+published+work[104:])

def cases():
    result=[]
    def add(label,name,roots,declared=None,status=None):
        declared=SIZES[name] if declared is None else declared
        code,_=predict(name,roots,declared)
        if status is not None:assert code==status,(label,code,status)
        result.append(dict(label=label,entry=name,roots=tuple(roots),declared=tuple(declared),status=code))
    base=sample();owner=domain(base)
    for epoch in (0,(1<<32)+17,(1<<63)+317,MAX):
        for period in (1,333333,1000000,100000000):
            for incarnation in (1,(1<<32)+1,MAX):
                raw=sample(epoch,epoch,period,owner=MAX,configuration=(1<<63)+1)
                add(f"init-epoch{epoch}-period{period}-id{incarnation}","init",(config(incarnation),raw,bytes(64)),status=0)
    for byte in range(0,64,4):
        dirty=bytearray(64);dirty[byte]=0x80
        add(f"init-dirty-byte{byte}","init",(config(),base,bytes(dirty)),status=2)
    for version in (0,2,(1<<32)+1,MAX):
        add(f"init-bad-version{version}","init",(config(version=version),base,bytes(64)),status=3)
    add("init-zero-incarnation","init",(config(0),base,bytes(64)),status=3)
    for count in (0,2,(1<<32)+1,MAX):
        add(f"init-not-first-sample{count}","init",(config(),changed(base,4,count),bytes(64)),status=5)
    invalid_samples=[]
    for period in (0,100000001,(1<<32)+333333,MAX):
        invalid_samples.append((f"period{period}",sample(period=period)))
    invalid_samples += [
        ("zero-handle",changed(base,5,0)),
        ("no-64bit-capability",changed(base,6,words(base)[6]^8192)),
        ("no-hardware-revision",changed(base,6,words(base)[6]&~255)),
        ("period-capability-disagree",changed(base,1,333334)),
        ("disabled",changed(base,7,0)),("legacy-enabled",changed(base,7,3)),
        ("zero-count",changed(base,4,0)),("elapsed-wrong",changed(base,3,5)),
        ("cycles-before-epoch",sample(16,17)),
        ("high-elapsed-alias",changed(base,3,(1<<32)+4))]
    for label,raw in invalid_samples:
        add("init-invalid-"+label,"init",(config(),raw,bytes(64)),status=5)
        add("sample-invalid-"+label,"sample",(owner,raw,WORK),status=5)
    for name,roots in (("init",(config(),base,bytes(64))),("sample",(owner,base,WORK))):
        for index,size in enumerate(SIZES[name]):
            for length in (0,1,size-1,size+1,(1<<32)+size,MAX):
                declared=list(SIZES[name]);declared[index]=length
                add(f"{name}-shape{index}-{length}",name,roots,declared,status=1)
    add("init-dirty-before-invalid-config","init",(config(0,0),invalid_samples[0][1],owner),status=2)
    add("init-config-before-invalid-sample","init",(config(0,0),invalid_samples[0][1],bytes(64)),status=3)
    for epoch in (0,(1<<63)+317,MAX):
        for period in (1,333333,100000000):
            for delta in sorted({0,1,1000001,min(1<<32,MAX-epoch),MAX-epoch}):
                if delta>MAX-epoch:continue
                raw=sample(epoch+delta,epoch,period,count=MAX,owner=MAX,configuration=(1<<63)+1)
                add(f"sample-epoch{epoch}-period{period}-delta{delta}","sample",(domain(raw,MAX),raw,WORK))
    for word,value,label in (
        (0,MAGIC^(1<<32),"magic-high"),(0,MAGIC^1,"magic-low"),(1,(1<<32)+1,"version-high"),
        (1,0,"version-zero"),(2,0,"zero-generation"),(3,0,"zero-provider"),
        (4,0,"zero-period"),(4,(1<<32)+333333,"period-high"),
        (6,words(owner)[6]^8192,"counter-width"),(6,words(owner)[6]&~255,"cap-revision"),
        (7,0,"disabled"),(7,3,"legacy")):
        add("domain-invalid-"+label,"sample",(changed(owner,word,value),base,WORK),status=4)
    add("domain-before-sample","sample",(bytes(64),invalid_samples[0][1],WORK),status=4)
    # Each mismatch remains structurally valid; full-width equality must reject.
    mismatches=[
        ("owner-high",changed(base,5,words(base)[5]^(1<<32))),
        ("capability-vendor-high",changed(base,6,words(base)[6]^(1<<16))),
        ("configuration-high",changed(base,7,(1<<32)+1)),
        ("different-period",sample(period=333334)),
        ("different-epoch",sample((1<<32)+21,(1<<32)+17))]
    for label,raw in mismatches:add("binding-"+label,"sample",(owner,raw,WORK),status=6)
    for incarnation in (1,(1<<32)+19,MAX):
        add(f"supplied-generation-full{incarnation}","sample",(domain(base,incarnation),base,WORK),status=0)
    exact=sample(MAX,0,D,count=MAX)
    add("exact-maximum-nanoseconds","sample",(domain(exact),exact,WORK),status=0)
    for period in (D+1,100000000):
        threshold=((MAX+1)*D-1)//period
        for delta in (threshold,threshold+1,MAX):
            raw=sample(delta,0,period,count=(1<<32)+1)
            add(f"conversion-boundary-period{period}-delta{delta}","sample",(domain(raw),raw,WORK),status=0 if delta==threshold else 7)
    rng=random.Random(0x434c4f434b5631)
    for index in range(48):
        period=rng.randrange(1,100000001)
        delta=rng.randrange(MAX+1);epoch=rng.randrange(MAX-delta+1)
        raw=sample(epoch+delta,epoch,period,count=rng.randrange(1,MAX+1),owner=rng.randrange(1,MAX+1),
                   configuration=(rng.randrange(1<<62)<<2)|1)
        add(f"independent-fullwidth-values-{index}","sample",(domain(raw,rng.randrange(1,MAX+1)),raw,WORK))
    assert len({case["label"] for case in result})==len(result)
    assert {case["status"] for case in result}==set(range(8))
    assert words(predict("sample",(owner,base,WORK))[1][2][72:104])==[(1<<63)+19,1,333332,1]
    return result

def histories():
    histories=[]
    for period in (333333,100000000):
        epoch=(1<<63)+317
        initial={"config":config(MAX),"sample":sample(epoch+4,epoch,period),"domain":bytes(64),"workspace":WORK}
        retained=dict(initial);steps=[]
        def add(label,name,used,updates):
            for key,raw in updates.items():
                assert key in ("config","sample")
                retained[key]=raw
            before=[retained[key] for key in used]
            status,after=predict(name,before)
            for key,raw in zip(used,after,strict=True):retained[key]=raw
            steps.append((label,name,tuple(used),updates))
            return status
        assert add("first-zero-state-init","init",("config","sample","domain"),{})==0
        assert add("first-sample-publication","sample",("domain","sample","workspace"),{})==0
        assert add("reinitialization-refused","init",("config","sample","domain"),{})==2
        for count,delta in enumerate((5,6,7,1000000,1000001,(1<<32)+9),2):
            raw=sample(epoch+delta,epoch,period,count=count)
            assert add(f"retained-success{count}","sample",("domain","sample","workspace"),{"sample":raw})==0
            if count==3:
                assert add("refused-zero-count-preserves-publication","sample",("domain","sample","workspace"),{"sample":changed(raw,4,0)})==5
            if count==5:
                assert add("refused-fullwidth-binding-preserves-workspace","sample",("domain","sample","workspace"),{"sample":changed(raw,7,(1<<32)+1)})==6
        if period==100000000:
            delta=MAX//100+1
            assert add("overflow-after-prior-publication","sample",("domain","sample","workspace"),
                       {"sample":sample(epoch+delta,epoch,period,count=MAX)})==7
        # The ordinary bridge does not claim hardware freshness or sequence ownership.
        assert add("structural-old-sample-not-authenticated","sample",("domain","sample","workspace"),
                   {"sample":sample(epoch+1,epoch,period,count=1)})==0
        assert add("nonempty-domain-before-bad-boot-config","init",("config","sample","domain"),
                   {"config":config(0,0)})==2
        histories.append(dict(name=f"retained-domain-period{period}",initial=initial,steps=steps,
                              final_roots={key:retained[key] for key in ("domain","workspace")}))
    return histories

def controls():
    raw=sample()
    return [dict(name=name,forced_converter_success_status=status,
                 roots=(domain(raw),raw,WORK),declared=SIZES["sample"])
            for name,status in (("provider-high-zero",1<<32),("provider-high-seven",(1<<32)+7))]

if __name__=="__main__":
    import json
    ordinary=cases();retained=histories()
    print(json.dumps(dict(status="REFERENCE_PASS",ordinary_cases=len(ordinary),
        retained_calls=sum(len(plan["steps"]) for plan in retained),histories=len(retained),
        controlled_provider_cases=len(controls()),native_calls=0),sort_keys=True))
