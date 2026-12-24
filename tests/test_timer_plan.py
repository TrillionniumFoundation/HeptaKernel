#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native earliest timer -> bounded one-shot count; no MMIO or wake claim."""
import ctypes, json, mmap, random, struct, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_timer_peek as peek
import test_timer_interrupt as intr
import test_timer_push as push
P,B,N,MAX,LIMIT,S,MASK=intr.P,intr.B,intr.N,intr.MAX,intr.LIMIT,intr.S,intr.MASK
REQ=struct.Struct("<QQQQ")
RES=struct.Struct("<QQQQQQ")
ROOT=Path(__file__).resolve().parents[1]

def oracle(req,st,cap):
    def reject(c): return c,RES.pack(c,0,0,0,0,0)
    if cap<48: return 1,b''
    if len(req)!=32 or len(st)!=S: return reject(2)
    gen,now,hz,bound=REQ.unpack(req)
    if now>LIMIT or not 1<=hz<=MASK or not 1<=bound<=MASK: return reject(2)
    code,rep,_=peek.oracle(struct.pack("<Q",gen),st,32)
    if code: return reject(code)
    _,g,t,d=peek.R.unpack(rep)
    if d<=now: return 0,RES.pack(0,g,t,d,0,0)
    ticks=((d-now)*hz+999999999)//1000000000
    return 0,RES.pack(0,g,t,d,min(ticks,bound),2 if ticks>bound else 1)

def check(fn,req,st,cap=48):
    a=B*3+req+B*8
    source=ctypes.create_string_buffer(a,len(a))
    out=ctypes.create_string_buffer(B*(cap+14),cap+14)
    live=ctypes.create_string_buffer(B*7+st+B*5,len(st)+12)
    rc,reply=oracle(req,st,cap)
    got=fn(ctypes.addressof(source)+3,len(req),ctypes.addressof(out)+5,cap,ctypes.addressof(live)+7,len(st))
    assert (got,out.raw,live.raw,source.raw)==(rc,B*5+reply+B*(cap+9-len(reply)),B*7+st+B*5,a),(got,rc,req.hex(),reply.hex())

def edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,6*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as mem:
        base=ctypes.addressof(ctypes.c_char.from_buffer(mem))
        q=REQ.pack(MAX,0,MASK,MASK); st=intr.state(MAX,[(LIMIT,32)])
        rq,out,live=base+ps-32,base+3*ps-48,base+5*ps-S
        ctypes.memmove(rq,q,32); ctypes.memmove(live,st,S)
        for i in (0,4): assert prot(base+i*ps,ps,mmap.PROT_READ)==0
        for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
        rc,reply=oracle(q,st,48)
        assert fn(rq,32,out,48,live,S)==rc
        assert ctypes.string_at(out,48)==reply and ctypes.string_at(live,S)==st
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,out,48,base+5*ps,0)==2
    return 3

def campaign(fn):
    n=0
    for g in (0,1,MAX):
        for delta in (0,1,2,999999999,1000000000,1000000001,(1<<32)-1,1<<32,(1<<32)+1,LIMIT):
            st=intr.state(g,[(delta,32)])
            for hz in (0,1,10,999999999,1000000000,1000000001,MASK,MASK+1):
                for bound in (0,1,2,127,2147483647,MASK,MASK+1):
                    for now in (0,delta):
                        check(fn,REQ.pack(g,now,hz,bound),st); n+=1
    for st in (intr.state(3,[]),intr.state(3,[(5,1),(5,2)]),intr.state(3,[(5,2),(7,2)]),intr.state(3,[(5,2),(LIMIT+1,1)]),intr.state(3,[(5,2)],blocked=1),intr.state(3,[],declared=129)):
        for gen in (3,4):
            for now in (0,5,LIMIT+1):
                for cap in (0,47,48,57):
                    check(fn,REQ.pack(gen,now,1000000000,127),st,cap); n+=1
    for qlen in range(65):
        for slen in (0,15,S-1,S,S+1):
            check(fn,(REQ.pack(1,0,1,1)+bytes(33))[:qlen],(intr.state(1,[(1,32)])+b'x')[:slen]); n+=1
    rng=random.Random(0x881A)
    for _ in range(6000):
        now=rng.randrange(LIMIT+1)
        d=rng.choice((rng.randrange(LIMIT+1),min(LIMIT,now+rng.randrange(1,1000000))))
        hz=rng.randrange(1,MASK+1)
        bound=rng.randrange(1,MASK+1)
        gen=rng.getrandbits(64)
        check(fn,REQ.pack(gen,now,hz,bound),intr.state(gen,[(d,32),(min(LIMIT,d+1),1)])); n+=1
    return n+edges(fn)

def main():
    compiler=Path(sys.argv[1]).resolve()
    out=Path(sys.argv[2]).resolve(); out.mkdir(parents=True,exist_ok=False)
    digest=push.sha(compiler)
    assert digest=="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    src=ROOT/'src/timer_plan.hepta'
    data=src.read_bytes()
    objects={"plan":push.build(compiler,src,out/'plan.so')}
    cases=campaign(push.bind(out/'plan.so'))
    controls=[
        ("due-equality",b"compare.le(tbest,current)",b"compare.lt(tbest,current)",REQ.pack(1,5,1,10),intr.state(1,[(5,1)])),
        ("round-exact",b"compare.ge(scaled,starget)",b"compare.gt(scaled,starget)",REQ.pack(1,0,1000000000,10),intr.state(1,[(1,1)])),
        ("drop-carry",b"int.add.wrap(high_product,carry)",b"int.add.wrap(high_product,high_product)",REQ.pack(1,0,1000000000,MASK),intr.state(1,[(5,1)])),
        ("cap-bypass",b"select(limited,fl,planned)",b"select(limited,planned,planned)",REQ.pack(1,0,MASK,2),intr.state(1,[(LIMIT,1)])),
        ("stale",b"compare.eq(gex,gcurr)",b"compare.eq(gcurr,gcurr)",REQ.pack(2,0,1,1),intr.state(1,[(5,1)])),
        ("unstable-tie",b"compare.lt(vexp,vbest)",b"compare.le(vexp,vbest)",REQ.pack(1,0,1,1),intr.state(1,[(5,1),(5,32)])),
    ]
    for name,old,new,req,st in controls:
        assert data.count(old)==1
        path=out/(name+'.hepta'); path.write_bytes(data.replace(old,new))
        objects[name]=push.build(compiler,path,out/(name+'.so'))
        try: check(push.bind(out/(name+'.so')),req,st)
        except AssertionError: pass
        else: raise AssertionError(name+' escaped oracle')
    report=dict(plan_calls=cases,negative_controls=len(controls),objects=objects,compiler=digest,locked_compiler=True,state_read_only=True,actual_timer_programming=False,actual_task_wake=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
