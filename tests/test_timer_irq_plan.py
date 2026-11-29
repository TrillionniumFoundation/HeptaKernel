#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Batch expiry plus bounded rearm plan, under exclusive ownership."""
import ctypes,json,random,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_timer_wake as w
import test_timer_batch as batch
import test_timer_push as push
ROOT=Path(__file__).resolve().parents[1]
Q=struct.Struct("<QQQQ")
R=struct.Struct("<QQQQQQQQ")
MAX=w.MAX
LIM=w.LIMIT
U32=(1<<32)-1
def oracle(req,st,cap):
    if cap<64: return 1,b'',st
    if len(req)!=32: return 2,R.pack(2,0,0,0,0,0,0,0),st
    gen,now,hz,limit=Q.unpack(req)
    if not 1<=hz<=U32 or not 1<=limit<=U32:
        return 2,R.pack(2,0,0,0,0,0,0,0),st
    rc,reply,after=batch.oracle(req[:16],st,32)
    _,g,mask,n=struct.unpack("<QQQQ",reply)
    if rc not in (0,4): return rc,R.pack(rc,g,mask,n,0,0,0,0),after
    g,count=w.P.unpack_from(after)
    rows=list(w.P.iter_unpack(after[16:16+count*16]))
    if not rows: return rc,R.pack(rc,g,mask,n,0,0,0,0),after
    deadline,token=min(rows,key=lambda row:row[0])
    assert deadline>now
    ticks=((deadline-now)*hz+999999999)//1000000000
    return rc,R.pack(rc,g,mask,n,token,deadline,min(ticks,limit),2 if ticks>limit else 1),after
def check(fn,req,st,cap=64):
    a=b'X'*3+req+b'X'*8
    source=ctypes.create_string_buffer(a,len(a))
    live=ctypes.create_string_buffer(b'X'*7+st+b'X'*5,len(st)+12)
    out=ctypes.create_string_buffer(b'X'*(cap+14),cap+14)
    rc,reply,after=oracle(req,st,cap)
    got=fn(ctypes.addressof(source)+3,len(req),ctypes.addressof(out)+5,cap,ctypes.addressof(live)+7,len(st))
    assert (got,out.raw,live.raw,source.raw)==(rc,b'X'*5+reply+b'X'*(cap+9-len(reply)),b'X'*7+after+b'X'*5,a),(got,rc,req.hex())
    return after
def campaign(fn):
    n=0
    for g in (0,1,MAX-1,MAX):
        for rows in ([],[(5,32)],[(5,1),(10,9),(10,2)],[(LIM,32)],[(5,1),(9,1)],[(5,1),(LIM+1,2)]):
            st=w.state(g,rows)
            for expected in (g,(g+1)&MAX):
                for now in (0,5,10,LIM,LIM+1):
                    for hz,cap in ((1,1),(1000000000,U32),(U32,1),(U32,U32),(0,1),(1,0),(U32+1,1),(1,U32+1)):
                        check(fn,Q.pack(expected,now,hz,cap),st);n+=1
    st=w.state(1,[(5,1),(10,2)])
    for qlen in range(34):
        for slen in (0,15,w.S-1,w.S,w.S+1):
            for cap in (0,31,47,63,64,71):
                check(fn,(Q.pack(1,5,1000000000,4)+b'x')[:qlen],(st+b'x')[:slen],cap);n+=1
    rng=random.Random(0x91)
    for _ in range(1000):
        tasks=rng.sample(range(1,33),rng.randrange(1,33))
        rows=[(rng.choice([0,1,10,1000000000,LIM,rng.randrange(100)]),t) for t in tasks]
        st=w.state(9,rows)
        for now in (0,10,100,LIM):
            req=Q.pack(w.P.unpack_from(st)[0],now,rng.choice([1,1000000000,U32]),rng.choice([1,3,U32]))
            st=check(fn,req,st);check(fn,req,st);n+=2
    return n
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=push.sha(compiler)
    assert digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    src=ROOT/'src/timer_irq_plan.hepta';data=src.read_bytes()
    original=(ROOT/'src/timer_batch.hepta').read_bytes().split(b'fn timer_batch(',1)[1].replace(b'qsize:usize = const() {"value":16}',b'qsize:usize = const() {"value":32}')
    assert data.split(b'fn timer_batch(',1)[1].split(b'fn tick_count(',1)[0]==original
    plan=(ROOT/'src/timer_plan.hepta').read_bytes()
    assert data.split(b'fn tick_count(',1)[1]==plan.split(b'fn tick_count(',1)[1].split(b'fn row_offset(',1)[0]
    objects={'irq_plan':push.build(compiler,src,out/'irq_plan.so')}
    calls=campaign(push.bind(out/'irq_plan.so'))
    controls=[
        ('invalid-rate',b'bool.and(hvalid,cvalid)',b'bool.or(hvalid,cvalid)',Q.pack(1,5,0,1),w.state(1,[(5,1),(10,2)])),
        ('wrong-tie',b'compare.lt(deadline,rd)',b'compare.le(deadline,rd)',Q.pack(1,5,1,1),w.state(1,[(5,1),(10,9),(10,2)])),
        ('wrong-order',b'compare.lt(deadline,rd)',b'compare.gt(deadline,rd)',Q.pack(1,5,1,1),w.state(1,[(5,1),(10,9),(12,2)])),
        ('lost-quiet-generation',b'call(gr,g8,gen)',b'call(gr,g8,gh)',Q.pack(2,0,1,1),w.state(2,[(5,1)])),
        ('cap-bypass',b'select(limited,tc,planned)',b'select(limited,planned,planned)',Q.pack(1,0,U32,1),w.state(1,[(LIM,1)])),
        ('miss-equal',b'compare.le(vexp,vnow)',b'compare.lt(vexp,vnow)',Q.pack(1,5,1,1),w.state(1,[(5,1)])),
    ]
    for name,old,new,q,st in controls:
        assert data.count(old)==1
        path=out/(name+'.hepta');path.write_bytes(data.replace(old,new))
        objects[name]=push.build(compiler,path,out/(name+'.so'))
        try: check(push.bind(out/(name+'.so')),q,st)
        except AssertionError: pass
        else: raise AssertionError(name+' escaped oracle')
    report=dict(irq_plan_calls=calls,negative_controls=len(controls),objects=objects,compiler=digest,locked_compiler=True,exclusive_owner_required=True,actual_task_wake=False,actual_timer_programming=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
