#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent unbounded-integer oracle and fixtures for CPU interval records.

This module imports no author, HIA parser, compiler, build support or native code.
All quantities are supplied numerical values, not authenticated timing data.
"""
from __future__ import annotations
import random
import struct

MAX = 18446744073709551615
MAGIC = int.from_bytes(b"HIACPU01","little")
NAMES = ("init","update","snapshot")
SIZES = {"init":(64,128),"update":(64,128),"snapshot":(40,128,64)}
PARAMETERS = {"init":("readbuf","mutbuf"),"update":("readbuf","mutbuf"),
              "snapshot":("readbuf","readbuf","mutbuf")}
ALLOWED = {0:{0,1,2,4,5},1:{0,1,3},2:{0,2},3:{1,3},4:{0,4},5:set()}
BUCKET = {0:8,1:7,2:9,3:9,4:10}
CANARY = bytes((17+index*29)&255 for index in range(64))

def pack(words):
    assert all(type(word) is int and 0 <= word <= MAX for word in words)
    return struct.pack("<"+"Q"*len(words),*words)

def words(raw):
    assert len(raw)%8==0
    return list(struct.unpack("<"+"Q"*(len(raw)//8),raw))

def changed(raw, word, value):
    result=words(raw);result[word]=value
    return pack(result)

def owner(*,phase=0,epoch=100,last=160,buckets=(11,17,13,19),revision=9,
          tid=37,incarnation=(1<<63)+5,clock=(1<<63)+9):
    return pack([MAGIC,1,tid,incarnation,revision,phase,last,*buckets,epoch,clock,0,0,0])

def request(state,now=None,target=None,snapshot=False):
    w=words(state)
    prefix=[1,w[2],w[3],w[4],w[12]]
    if snapshot:
        return pack(prefix)
    return pack(prefix+[w[6] if now is None else now,w[5] if target is None else target,0])

def config(*,tid=37,incarnation=(1<<63)+5,clock=(1<<63)+9,now=100):
    return pack([1,tid,tid,incarnation,clock,now,0,0])

def valid(w):
    return (len(w)==16 and w[0]==MAGIC and w[1]==1 and 1<=w[2]<=2147483647
            and w[3]!=0 and w[4]!=0 and w[5] in ALLOWED and w[12]!=0
            and w[13:]==[0,0,0] and w[6]>=w[11]
            and sum(w[7:11])==w[6]-w[11])

def common(q,w,operation):
    if not valid(w):
        return 4
    if q[0]!=1 or (operation=="update" and q[7]!=0):
        return 5
    if q[1:3]!=[w[2],w[3]]:
        return 6
    if q[4]!=w[12]:
        return 7
    if q[3]!=w[4]:
        return 8
    return 0

def predict(operation,roots,declared=None):
    roots=tuple(roots)
    assert operation in NAMES and len(roots)==len(SIZES[operation])
    if declared is None:
        declared=tuple(len(raw) for raw in roots)
    if tuple(declared)!=SIZES[operation]:
        return 1,roots
    assert tuple(len(raw) for raw in roots)==SIZES[operation]
    q,w=words(roots[0]),words(roots[1])
    if operation=="init":
        if roots[1]!=bytes(128):
            return 3,roots
        if not (q[0]==1 and 1<=q[1]<=2147483647 and q[1]==q[2]
                and q[3]!=0 and q[4]!=0 and q[6:]==[0,0]):
            return 2,roots
        initialized=pack([MAGIC,1,q[1],q[3],1,0,q[5],0,0,0,0,q[5],q[4],0,0,0])
        return 0,(roots[0],initialized)
    status=common(q,w,operation)
    if status:
        return status,roots
    if operation=="snapshot":
        return 0,(roots[0],roots[1],pack(w[7:11]+[w[11],w[6],w[5],w[4]]))
    if w[5]==5:
        return 9,roots
    if q[5]<w[6]:
        return 10,roots
    if w[4]==MAX:
        return 11,roots
    if q[6] not in ALLOWED[w[5]]:
        return 12,roots
    delta=q[5]-w[6]
    bucket=BUCKET[w[5]]
    new=w[bucket]+delta
    if new>MAX:
        return 13,roots
    result=w.copy()
    result[bucket]=new
    result[4]+=1
    result[5]=q[6]
    result[6]=q[5]
    assert valid(result)
    return 0,(roots[0],pack(result))

def cases():
    result=[]
    def add(label,operation,roots,declared=None):
        roots=tuple(roots)
        d=SIZES[operation] if declared is None else tuple(declared)
        status,_=predict(operation,roots,d)
        result.append(dict(label=label,entry=operation,roots=roots,declared=d,status=status))
    base=owner()
    for tid in (1,37,2147483647):
        for now in (0,1<<32,1<<63,MAX):
            add(f"init-valid-{tid}-{now}","init",(config(tid=tid,now=now),bytes(128)))
    for word,values in ((0,(0,2,(1<<32)+1)),(1,(0,2147483648,(1<<32)+37,MAX)),
                        (2,(0,38,(1<<32)+37)),(3,(0,)),(4,(0,)),
                        (6,(1,1<<32,MAX)),(7,(1,1<<32,MAX))):
        for value in values:
            add(f"init-invalid-word{word}-{value}","init",(changed(config(),word,value),bytes(128)))
    for index in range(128):
        dirty=bytearray(128);dirty[index]=1<<(index%8)
        add(f"init-dirty-byte-{index}","init",(config(),bytes(dirty)))
    add("init-dirty-before-bad-config","init",(bytes(64),base))
    # All declared lengths are exercised with real, disjoint, valid backing memory.
    # No invalid-pointer or protected-page experiment is claimed here.
    for operation in NAMES:
        roots=(config(),bytes(128)) if operation=="init" else (
            (request(base),base) if operation=="update" else (request(base,snapshot=True),base,CANARY))
        for slot,wanted in enumerate(SIZES[operation]):
            for wrong in (0,1,wanted-1,wanted+1,(1<<32)+wanted,MAX):
                sizes=list(SIZES[operation]);sizes[slot]=wrong
                add(f"shape-{operation}-{slot}-{wrong}",operation,roots,sizes)
    for before in range(6):
        for after in (*range(7),(1<<32)+before,MAX):
            for delta in (0,37):
                state=owner(phase=before)
                add(f"edge-{before}-{after}-delta{delta}","update",
                    (request(state,160+delta,after),state))
        state=owner(phase=before)
        add(f"snapshot-phase{before}","snapshot",(request(state,snapshot=True),state,CANARY))
    bad_fields={0:(0,MAGIC^1),1:(0,2,(1<<32)+1),2:(0,2147483648,(1<<32)+37),
                3:(0,),4:(0,),5:(6,(1<<32),MAX),6:(99,159,161),
                7:(12,MAX),8:(18,MAX),9:(14,MAX),10:(20,MAX),
                11:(99,101,161),12:(0,),13:(1,1<<32),14:(1,1<<63),15:(1,MAX)}
    for word,values in bad_fields.items():
        for value in values:
            state=changed(base,word,value)
            assert not valid(words(state))
            for operation in ("update","snapshot"):
                q=request(base,snapshot=operation=="snapshot")
                roots=(q,state) if operation=="update" else (q,state,CANARY)
                add(f"bad-state-{operation}-{word}-{value}",operation,roots)
    # Modular sums would accept these invalid owners; unbounded conservation rejects them.
    wrapped=owner(epoch=0,last=0,buckets=(MAX,1,0,0))
    for operation in ("update","snapshot"):
        q=request(wrapped,snapshot=operation=="snapshot")
        add(f"sum-wrap-{operation}",operation,(q,wrapped) if operation=="update" else (q,wrapped,CANARY))
    for operation in ("update","snapshot"):
        q=request(base,snapshot=operation=="snapshot")
        fields={0:(0,2,(1<<32)+1),1:(0,38,(1<<32)+37),
                2:(5,(1<<63)+6),3:(0,8,10,(1<<32)+9,MAX),
                4:(0,9,(1<<63)+10)}
        if operation=="update":
            fields[7]=(1,1<<32,MAX)
        for word,values in fields.items():
            for value in values:
                modified=changed(q,word,value)
                add(f"request-{operation}-{word}-{value}",operation,
                    (modified,base) if operation=="update" else (modified,base,CANARY))
        # Rejection priority when more than one field is wrong.
        all_bad=pack([0]*len(words(q)))
        add(f"bad-state-before-request-{operation}",operation,
            (all_bad,bytes(128)) if operation=="update" else (all_bad,bytes(128),CANARY))
        add(f"version-before-owner-{operation}",operation,
            (all_bad,base) if operation=="update" else (all_bad,base,CANARY))
    for phase in range(5):
        for high in (1<<32,1<<63,MAX-1):
            buckets=[0,0,0,0];buckets[BUCKET[phase]-7]=high
            state=owner(phase=phase,epoch=0,last=high,buckets=tuple(buckets))
            add(f"fullwidth-bucket-{phase}-{high}","update",(request(state,MAX,phase),state))
        state=owner(phase=phase,epoch=MAX-5,last=MAX-3,buckets=(0,2,0,0))
        add(f"high-epoch-{phase}","update",(request(state,MAX,phase),state))
    for revision in (MAX-1,MAX):
        state=owner(revision=revision)
        add(f"revision-{revision}","update",(request(state,160,0),state))
        add(f"snapshot-revision-{revision}","snapshot",(request(state,snapshot=True),state,CANARY))
    for now in (0,1,159):
        add(f"clock-backwards-{now}","update",(request(base,now,0),base))
    exhausted=owner(revision=MAX)
    add("backwards-before-revision","update",(request(exhausted,0,MAX),exhausted))
    add("revision-before-edge","update",(request(exhausted,160,MAX),exhausted))
    exited=owner(phase=5,revision=MAX)
    add("exit-before-time-and-revision","update",(request(exited,0,MAX),exited))
    # Independent, fixed-seed full-width partitions cover simultaneous large buckets.
    rng=random.Random(0x435055494E5431)
    for index in range(96):
        epoch=rng.randrange(1<<64)
        now=rng.randrange(epoch,1<<64)
        last=rng.randrange(epoch,now+1)
        elapsed=last-epoch
        cuts=sorted([0,elapsed]+[rng.randrange(elapsed+1) for _ in range(3)])
        buckets=tuple(cuts[i+1]-cuts[i] for i in range(4))
        phase=index%5
        revision=rng.randrange(1,MAX)
        state=owner(phase=phase,epoch=epoch,last=last,buckets=buckets,revision=revision,
                    tid=rng.randrange(1,2147483648),incarnation=rng.randrange(1,1<<64),
                    clock=rng.randrange(1,1<<64))
        target=sorted(ALLOWED[phase])[index%len(ALLOWED[phase])]
        add(f"seeded-fullwidth-{index}","update",(request(state,now,target),state))
    assert len({case["label"] for case in result})==len(result)
    assert {case["status"] for case in result}==set(range(13))
    return result

def histories():
    result=[]
    def make(label,start_config,events,initial_state=bytes(128)):
        initial={"config":start_config,"state":initial_state,"request":bytes(64),
                 "query":bytes(40),"output":CANARY}
        state=initial_state
        steps=[]
        def add(name,operation,used,updates):
            nonlocal state
            steps.append((name,operation,used,updates))
            roots=[]
            for key in used:
                roots.append(state if key=="state" else updates.get(key,initial[key]))
            status,after=predict(operation,roots)
            if operation in ("init","update") and status==0:
                state=after[1]
            return status
        if initial_state==bytes(128):
            assert add(label+"-init","init",("config","state"),{})==0
            assert add(label+"-repeat-init","init",("config","state"),{})==3
        for index,(now,target) in enumerate(events):
            q=request(state,now,target)
            assert add(f"{label}-update-{index}","update",("request","state"),{"request":q})==0
            query=request(state,snapshot=True)
            assert add(f"{label}-snapshot-{index}","snapshot",("query","state","output"),{"query":query})==0
            if index in (0,len(events)//2):
                stale=changed(q,3,words(q)[3])
                # q is from the previous revision; rejected after that successful update.
                assert add(f"{label}-stale-{index}","update",("request","state"),{"request":stale})==8
                wrong=changed(query,4,words(query)[4]^1)
                assert add(f"{label}-clock-{index}","snapshot",("query","state","output"),{"query":wrong})==7
        if words(state)[5]==5:
            assert add(label+"-after-exit","update",("request","state"),
                       {"request":request(state,words(state)[6],5)})==9
            assert add(label+"-frozen-snapshot","snapshot",("query","state","output"),
                       {"query":request(state,snapshot=True)})==0
        result.append(dict(name=label,initial=initial,steps=steps,final_state=state))
        return state
    normal=make("complete-history",config(),[(110,1),(160,3),(170,3),(180,1),(200,0),
        (210,2),(220,0),(230,4),(300,4),(310,0),(315,0),(315,0),(315,1),(325,0),(330,5)])
    assert words(normal)==[MAGIC,1,37,(1<<63)+5,16,5,330,80,40,30,80,100,(1<<63)+9,0,0,0]
    high=make("near-u64",config(now=MAX-5),[(MAX-3,1),(MAX,0),(MAX,5)])
    assert words(high)[7:12]==[3,2,0,0,MAX-5]
    zero=make("zero-at-u64",config(now=MAX),[(MAX,p) for p in (0,1,3,1,0,2,0,4,0,5)])
    assert words(zero)[7:11]==[0,0,0,0]
    last=owner(revision=MAX-1)
    saturated=make("revision-limit",config(),[(160,0)],last)
    assert words(saturated)[4]==MAX
    q=request(saturated,160,0)
    result[-1]["steps"].append(("revision-limit-refuse","update",("request","state"),{"request":q}))
    assert predict("update",(q,saturated))[0]==11
    return result

def main():
    rows=cases()
    plans=histories()
    import json
    print(json.dumps(dict(status="REFERENCE_PASS",ordinary_cases=len(rows),
        retained_calls=sum(len(p["steps"]) for p in plans),histories=len(plans),
        reachable_statuses=sorted({row["status"] for row in rows}),native_calls=0),sort_keys=True))

if __name__=="__main__":
    main()
