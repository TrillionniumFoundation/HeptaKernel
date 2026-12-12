#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exclusive-owner batch expiry; independent full byte-state oracle."""
import ctypes,json,mmap,random,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_timer_wake as w
import test_timer_push as push
P,R,B,N,MAX,LIMIT,S,MASK=w.P,w.R,w.B,w.N,w.MAX,w.LIMIT,w.S,w.MASK
ROOT=Path(__file__).resolve().parents[1]
def oracle(req,st,cap):
    def reject(c): return c,R.pack(c,0,0,0),st
    if cap<32: return 1,b'',st
    if len(req)!=16 or len(st)!=S: return reject(2)
    expected,now=P.unpack(req)
    g,n=P.unpack_from(st); ready,blocked=P.unpack_from(st,S-16)
    if now>LIMIT or n>N or ready>MASK or blocked>MASK or ready&blocked: return reject(2)
    if expected!=g: return reject(5)
    if n==0: return reject(3)
    rows=list(P.iter_unpack(st[16:16+n*16]))
    tokens=[t for _,t in rows]
    if any(d>LIMIT or not 1<=t<=32 for d,t in rows): return reject(2)
    if len(set(tokens))!=n or any(not blocked&(1<<(t-1)) for t in tokens): return reject(2)
    due=[t for d,t in rows if d<=now]
    if not due: return reject(4)
    if g==MAX: return reject(6)
    keep=[(d,t) for d,t in rows if d>now]
    mask=sum(1<<(t-1) for t in due)
    after=P.pack(g+1,len(keep))+b''.join(P.pack(*row) for row in keep)+bytes(16*len(due))
    after+=st[16+n*16:S-16]+P.pack(ready|mask,blocked&~mask)
    return 0,R.pack(0,g+1,mask,len(due)),after
def check(fn,req,st,cap=32):
    a=B*3+req+B*8
    source=ctypes.create_string_buffer(a,len(a))
    out=ctypes.create_string_buffer(B*(cap+14),cap+14)
    live=ctypes.create_string_buffer(B*7+st+B*5,len(st)+12)
    rc,reply,after=oracle(req,st,cap)
    got=fn(ctypes.addressof(source)+3,len(req),ctypes.addressof(out)+5,cap,ctypes.addressof(live)+7,len(st))
    assert (got,out.raw,live.raw,source.raw)==(rc,B*5+reply+B*(cap+9-len(reply)),B*7+after+B*5,a),(got,rc,req.hex())
    return after
def edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,6*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as mem:
        base=ctypes.addressof(ctypes.c_char.from_buffer(mem))
        q=P.pack(7,5); st=w.state(7,[(t%7,t) for t in range(32,0,-1)])
        rq,out,live=base+ps-16,base+3*ps-32,base+5*ps-S
        ctypes.memmove(rq,q,16); ctypes.memmove(live,st,S)
        assert prot(base,ps,mmap.PROT_READ)==0
        for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
        rc,reply,after=oracle(q,st,32)
        assert fn(rq,16,out,32,live,S)==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,S)==after
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,out,32,base+5*ps,0)==2
    return 3
def campaign(fn):
    n=0
    for g in (0,1,MAX-1,MAX):
        states=[w.state(g,[]),w.state(g,[(5,32)]),w.state(g,[(5,2),(8,1),(5,32),(9,3)]),w.state(g,[(5,t) for t in range(1,33)]),w.state(g,[(5,1),(5,1)]),w.state(g,[(5,1),(LIMIT+1,2)]),w.state(g,[(5,1),(5,33)]),w.state(g,[(5,1)],blocked=0),w.state(g,[(5,1)],ready=1),w.state(g,[],declared=129)]
        for st in states:
            for expected in (g,(g+1)&MAX):
                for now in (0,4,5,8,9,LIMIT,LIMIT+1):
                    for cap in (0,31,32,41):
                        check(fn,P.pack(expected,now),st,cap);n+=1
    for qlen in range(33):
        for slen in (0,15,S-1,S,S+1):
            check(fn,(P.pack(1,5)+bytes(32))[:qlen],(w.state(1,[(5,32)])+b'x')[:slen]);n+=1
    rng=random.Random(0x89B)
    for _ in range(1200):
        tasks=rng.sample(range(1,33),rng.randrange(1,33))
        rows=[(rng.randrange(20),t) for t in tasks]
        mask=sum(1<<(t-1) for t in tasks)
        other=MASK^mask; ready=rng.getrandbits(32)&other
        blocked=mask|(rng.getrandbits(32)&other&~ready)
        st=w.state(10,rows,ready,blocked)
        for now in (0,5,10,15,19):
            req=P.pack(P.unpack_from(st)[0],now)
            st=check(fn,req,st);check(fn,req,st);n+=2
    return n+edges(fn)
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=push.sha(compiler)
    pinned=digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    if not pinned: assert len(sys.argv)==4 and sys.argv[3]=='--experimental-965' and digest=='b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd'
    src=ROOT/'src/timer_batch.hepta'; data=src.read_bytes()
    assert data.split(b'fn row_offset(',1)[1]==(ROOT/'src/timer_wake.hepta').read_bytes().split(b'fn row_offset(',1)[1]
    objects={'batch':push.build(compiler,src,out/'batch.so')}
    calls=campaign(push.bind(out/'batch.so'))
    controls=[
        ('miss-equal',b'compare.le(vexp,vnow)',b'compare.lt(vexp,vnow)',w.state(1,[(5,32)])),
        ('lost-ready',b'bit.or(old_ready,fmask)',b'bit.or(old_ready,old_ready)',w.state(1,[(5,32),(5,1)])),
        ('lost-blocked',b'bit.xor(old_blocked,fmask)',b'bit.or(old_blocked,fmask)',w.state(1,[(5,32)])),
        ('no-generation',b'int.add.wrap(pgen,pone)',b'int.mul.wrap(pgen,pone)',w.state(1,[(5,32)])),
        ('late-invalid',b'bool.and(kisblocked,kunique)',b'bool.or(kisblocked,kunique)',w.state(1,[(5,1),(9,1)])),
        ('no-tail-zero',b'call(zs,tail,z0)',b'call(zs,tail,zi)',w.state(1,[(9,1),(5,32)])),
    ]
    for name,old,new,st in controls:
        assert data.count(old)==1
        path=out/(name+'.hepta');path.write_bytes(data.replace(old,new))
        objects[name]=push.build(compiler,path,out/(name+'.so'))
        try: check(push.bind(out/(name+'.so')),P.pack(1,5),st)
        except AssertionError: pass
        else: raise AssertionError(name+' escaped oracle')
    report=dict(batch_calls=calls,negative_controls=len(controls),objects=objects,compiler=digest,locked_compiler=pinned,exclusive_owner_required=True,actual_task_wake=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
