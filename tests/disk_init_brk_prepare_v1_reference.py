#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent value oracle/corpus for brk preparation; no native execution."""
from __future__ import annotations
import json
import random
import struct
from pathlib import Path
import disk_init_brk_data_rlimit_admission_v1_reference as admission

MASK=(1<<64)-1
SIZES=(168,64,160)
MAGIC=int.from_bytes(b"HIABRQ01","little")
PAGE=4096

def word(raw,at): return int.from_bytes(raw[at:at+8],"little")
def put(raw,at,value):
    result=bytearray(raw)
    result[at:at+8]=int(value).to_bytes(8,"little")
    return bytes(result)

def planned(state,requested):
    """Integer geometry for the unchanged plan's sixteen fields."""
    magic,version,epoch,minimum,current,ceiling,low,high=struct.unpack("<8Q",state)
    assert admission._canonical_state((magic,version,epoch,minimum,current,ceiling,low,high))
    align=lambda value:((value+PAGE-1)//PAGE)*PAGE
    if requested==0: decision,target=0,current
    elif requested<minimum or requested>ceiling or (epoch==MASK and requested!=current):
        decision,target=4,current
    else:
        target=requested
        decision=1 if align(current)==align(target) else (2 if target>current else 3)
    old_end,new_end=align(current),align(target)
    size=abs(new_end-old_end)
    start=min(new_end,old_end) if size else 0
    return struct.pack("<16Q",int.from_bytes(b"HIABRP01","little"),1,requested,decision,
        target,old_end,new_end,start,size,size//PAGE,epoch,minimum,current,ceiling,low,high)

def reference(before,lengths=SIZES):
    if len(before)!=3 or len(lengths)!=3: raise ValueError("three roots required")
    if any(type(x)is not int or not 0<=x<=MASK for x in lengths):
        raise ValueError("full unsigned lengths required")
    if any(type(x)is not bytes for x in before):raise ValueError("immutable root snapshots required")
    request,state,output=before
    after=list(before)
    if tuple(lengths)!=SIZES:
        return {"status":MASK-21,"after":after,"admission":None,"model_planner_calls":0}
    if tuple(map(len,before))!=SIZES:raise ValueError("complete resident values required")
    requested=word(request,160)
    gate=admission.reference(state,request[:160],requested)["return_u64"]
    if gate not in (0,1,2):
        return {"status":gate,"after":after,"admission":gate,"model_planner_calls":0}
    header=struct.pack("<4Q",MAGIC,gate,word(state,32),requested)
    after[2]=header+(planned(state,requested) if gate==0 else output[32:])
    return {"status":0,"after":after,"admission":gate,"model_planner_calls":int(gate==0)}

def seed(requested=None,*,limit=MASK,epoch=7,ceiling=0x240000,current=0x202123,
         minimum=0x200000,start_brk=0x200000,end_data=0x204000,start_data=0x200000):
    state=struct.pack("<8Q",int.from_bytes(b"HIABRK01","little"),1,epoch,
                      minimum,current,ceiling,0x200000,0x240000)
    capture=struct.pack("<12Q",admission.CAPTURE_MAGIC,1,42,9,17,42,9,17,
                        limit,start_brk,end_data,start_data)+state
    requested=current if requested is None else requested
    request=capture+struct.pack("<Q",requested)
    output=bytes((i*53+19)%256 for i in range(160))
    return (request,state,output)

def corpus():
    rows=[]
    def add(name,before,lengths=SIZES,phase="boundary"):
        rows.append({"id":name,"before":list(before),"lengths":tuple(lengths),"phase":phase})
    values=(0,0x1fffff,0x200000,0x200001,0x201000,0x202000,0x202123,
            0x202124,0x202fff,0x203000,0x23ffff,0x240000,0x240001,1<<32,1<<63,MASK)
    limits=(0,1,0x4000,0x6122,0x6123,0x6124,0x7000,MASK)
    for requested in values:
        for limit in limits:
            add(f"geometry/{requested}/{limit}",seed(requested,limit=limit))
    for epoch in (1,MASK-1,MASK):
        for requested in (0,0x200001,0x202123,0x202124,0x203001,0x240001):
            add(f"epoch/{epoch}/{requested}",seed(requested,epoch=epoch))
    # Reduced RLIMIT must be checked before even same-page or shrinking plans.
    add("reduced-limit/same-page",seed(0x202124,limit=0x6123))
    add("reduced-limit/shrink",seed(0x202001,limit=0x6000))
    # The independent absolute ceiling remains a later planner refusal.
    add("independent-ceiling",seed(0x203001,ceiling=0x202fff))
    initial=seed()
    for field in (0,8,16,24,32,40,48,56):
        request,state,output=initial
        corrupted=put(state,field,0 if field!=32 else MASK)
        add(f"invalid-state/{field}",(request,corrupted,output))
    for at in (0,8,16,24,32):
        request,state,output=initial
        add(f"capture-format/{at}",(put(request,at,0),state,output))
    for at in (40,48,56):
        request,state,output=initial
        for value in (0,1<<32,1<<63,MASK):
            add(f"capture-binding/{at}/{value}",(put(request,at,value),state,output))
    for index in range(64):
        request,state,output=initial
        corrupt=bytearray(request);corrupt[96+index]^=128
        add(f"state-binding-byte/{index}",(bytes(corrupt),state,output))
    for which,size in enumerate(SIZES):
        for length in (0,1,size-1,size+1,(1<<32)+size,1<<63,MASK):
            lengths=list(SIZES);lengths[which]=length
            add(f"shape/{which}/{length}",initial,lengths,"shape")
    # Complete u64 arithmetic inputs, including wrap; no address access represented.
    for limit,start_brk,end_data,start_data in (
        (1,MASK,MASK,0),(1,0,0,MASK),(MASK-1,MASK-17,1<<63,MASK),
        (MASK,0,MASK,0),(1<<63,1<<63,0,MASK),(0,0,0,0)):
        add(f"scalar-wrap/{limit}/{start_brk}/{end_data}/{start_data}",
            seed(0x203000,limit=limit,start_brk=start_brk,end_data=end_data,start_data=start_data))
    rng=random.Random(0x42524B31)
    for index in range(600):
        minimum=0x200000+rng.randrange(0x1000)
        current=minimum+rng.randrange(0x10000)
        ceiling=current+rng.randrange(0x240000-current+1)
        requested=rng.choice([rng.getrandbits(64),rng.randrange(0x1ff000,0x241000),current])
        limit=rng.choice([MASK,rng.getrandbits(64),rng.randrange(0x50000)])
        add(f"random/{index}",seed(requested,limit=limit,current=current,
            minimum=minimum,ceiling=ceiling,epoch=rng.choice((1,7,MASK))),phase="random")
    assert len({r["id"] for r in rows})==len(rows)
    return rows

def verify_inherited_literals(root):
    data=json.loads((Path(root)/"tests/disk_init_brk_data_rlimit_admission_v1_cases.json").read_text())
    counts={"model_cases":0,"model_domain_cases":0}
    for case in admission.iter_cases(data):
        expected=case["expected"]
        try: observed=admission.reference(**case["kwargs"])
        except admission.ModelDomainError:
            assert expected["kind"]=="model-domain-error",case["id"]
            counts["model_domain_cases"]+=1
        else:
            assert expected["kind"]=="admission",case["id"]
            for key in ("return_u64","decision","stage","modeled_scalar_calls","scalar_return_u64"):
                assert observed[key]==expected[key],(case["id"],key,observed,expected)
            assert expected["views_preserved"] is True
            assert observed["state_after"]==case["kwargs"]["state"]
            assert observed["capture_after"]==case["kwargs"]["capture"]
            counts["model_cases"]+=1
    assert counts=={"model_cases":142,"model_domain_cases":2}
    return counts
