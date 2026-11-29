#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native exact-token early wake -> ready/blocked transition, exclusive-owner state only."""
import ctypes, json, mmap, random, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_timer_pop as pop
import test_timer_push as push
P,R,B,N,MAX,LIMIT = pop.PAIR,pop.RESULT,pop.POISON,pop.N,pop.GEN_MAX,pop.LIMIT
S=pop.STATE_BYTES+16
MASK=(1<<32)-1
ROOT=Path(__file__).resolve().parents[1]
def state(g,rows,ready=0,blocked=None,declared=None):
    if blocked is None:
        blocked=0
        for _,t in rows:
            if 1<=t<=32: blocked |= 1<<(t-1)
    return pop.state(g,rows,declared)+P.pack(ready,blocked)
def oracle(req,st,cap):
    def reject(c): return c,R.pack(c,0,0,0),st
    if cap<32: return 1,b'',st
    if len(req)!=16 or len(st)!=S: return reject(2)
    expected,target=P.unpack(req)
    g,count=P.unpack_from(st)
    ready,blocked=P.unpack_from(st,pop.STATE_BYTES)
    if not 1<=target<=32 or count>N or ready>MASK or blocked>MASK or ready&blocked: return reject(2)
    if expected!=g: return reject(5)
    if not count: return reject(3)
    rows=list(P.iter_unpack(st[16:16+count*16]))
    tokens=[t for _,t in rows]
    if any(w>LIMIT or not 1<=t<=32 for w,t in rows): return reject(2)
    if len(set(tokens))!=count or any(not blocked&(1<<(t-1)) for t in tokens): return reject(2)
    i=next((i for i,(_,t) in enumerate(rows) if t==target),None)
    if i is None: return reject(4)
    when,t=rows[i]
    if g==MAX: return reject(6)
    bit=1<<(t-1)
    del rows[i]
    result=P.pack(g+1,count-1)+b''.join(P.pack(*row) for row in rows)+bytes(16)
    result+=st[16+count*16:pop.STATE_BYTES]+P.pack(ready|bit,blocked&~bit)
    return 0,R.pack(0,g+1,t,when),result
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
        q=P.pack(7,5); st=state(7,[(5,t) for t in range(32,0,-1)])
        rq,out,live=base+ps-len(q),base+3*ps-32,base+5*ps-S
        ctypes.memmove(rq,q,len(q)); ctypes.memmove(live,st,S)
        assert prot(base,ps,mmap.PROT_READ)==0
        for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
        rc,reply,after=oracle(q,st,32)
        assert fn(rq,16,out,32,live,S)==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,S)==after
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,out,32,base+5*ps,0)==2
    return 3
def campaign(fn,arm,expire):
    import test_timer_arm_ready as ar
    import test_timer_wake as wake
    n=0
    for g in (0,1,MAX-1,MAX):
        cases=[state(g,[]),state(g,[(1,32)],1),state(g,[(9,3),(1,2),(1,32)],1),
               state(g,[(1,1),(1,1)]),state(g,[(1,33)]),state(g,[(1,0)]),
               state(g,[(1,1),(LIMIT+1,2)]),state(g,[(1,1),(2,2)],blocked=1),
               state(g,[(1,1)],ready=1),state(g,[(1,1)],ready=1<<32),
               state(g,[(1,1)],blocked=(1<<32)|1),state(g,[],declared=129),
               state(g,[(1,t) for t in range(1,33)]),state(g,[(1,1)]*128)]
        for expected in (g,(g+1)&MAX):
            for st in cases:
                for target in (0,1,2,3,32,33,MAX):
                    for cap in (0,31,32,41):
                        check(fn,P.pack(expected,target),st,cap); n+=1
    for qlen in range(33):
        for slen in (0,15,S-1,S,S+1):
            check(fn,(P.pack(7,32)+bytes(32))[:qlen],(state(7,[(5,32)])+b'x')[:slen]); n+=1
    rnd=random.Random(0xA1184); mixed=0
    for _ in range(80):
        st=state(0,[],MASK)
        for _ in range(100):
            g,c=P.unpack_from(st)
            ready,blocked=P.unpack_from(st,S-16)
            if ready and (not c or rnd.random()<.55):
                token=rnd.choice([i+1 for i in range(32) if ready&(1<<i)])
                q=ar.REQ.pack(g,rnd.randrange(100),token)
                st=ar.check(arm,q,st); ar.check(arm,q,st)
            elif rnd.random()<.7:
                token=rnd.choice([t for _,t in P.iter_unpack(st[16:16+c*16])])
                q=P.pack(g,token)
                st=check(fn,q,st); check(fn,q,st)
            else:
                q=P.pack(g,99)
                st=wake.check(expire,q,st); wake.check(expire,q,st)
            mixed+=2
        while P.unpack_from(st)[1]:
            g,c=P.unpack_from(st)
            token=P.unpack_from(st,16+(c-1)*16)[1]
            st=check(fn,P.pack(g,token),st); mixed+=1
        assert P.unpack_from(st,S-16)==(MASK,0)
    return n+edges(fn),mixed
def main():
    compiler=Path(sys.argv[1]).resolve()
    out=Path(sys.argv[2]).resolve(); out.mkdir(parents=True,exist_ok=False)
    digest=push.sha(compiler)
    pinned=digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    if not pinned:
        assert len(sys.argv)==4 and sys.argv[3]=='--experimental-965' and digest=='b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd'
    src=ROOT/'src/timer_interrupt.hepta'; a=src.read_bytes()
    assert a.split(b'fn row_offset(',1)[1]==(ROOT/'src/timer_pop.hepta').read_bytes().split(b'fn row_offset(',1)[1]
    objects={name:push.build(compiler,ROOT/'src'/file,out/(name+'.so')) for name,file in [('interrupt','timer_interrupt.hepta'),('arm','timer_arm_ready.hepta'),('wake','timer_wake.hepta')]}
    good=state(9,[(1,2),(99,32)],1)
    controls=[('wrong-selection',b'compare.eq(vnew,vnow)',b'compare.eq(vnew,vnew)',good,2),
              ('lost-ready',b'call(fs,wake_ro,new_ready)',b'call(fs,wake_ro,old_ready)',good,32),
              ('lost-blocked',b'call(fs,wake_bo,new_blocked)',b'call(fs,wake_bo,old_blocked)',good,32),
              ('lost-generation',b'int.add.wrap(pgen,pone)',b'int.mul.wrap(pgen,pone)',good,32),
              ('duplicate',b'bool.and(kisblocked,kunique)',b'bool.or(kisblocked,kunique)',state(9,[(3,2),(4,2)]),2),
              ('lost-compaction',b'call(ys,to_row,moved_exp)',b'call(ys,from_row,moved_exp)',good,2)]
    for name,old,new,st,token in controls:
        assert a.count(old)==1
        path=out/(name+'.hepta'); path.write_bytes(a.replace(old,new))
        objects[name]=push.build(compiler,path,out/(name+'.so'))
        try: check(push.bind(out/(name+'.so')),P.pack(9,token),st)
        except AssertionError: pass
        else: raise AssertionError(name+' escaped oracle')
    n,mixed=campaign(push.bind(out/'interrupt.so'),push.bind(out/'arm.so'),push.bind(out/'wake.so'))
    report=dict(interrupt_calls=n,mixed_arm_expiry_interrupt_replay_calls=mixed,negative_controls=len(controls),objects=objects,compiler=digest,locked_compiler=pinned,exclusive_owner_required=True,actual_task_wake=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
