#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native generation-bound next-deadline observation, never a timer mutation."""
import ctypes, json, mmap, random, struct, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_timer_interrupt as intr
import test_timer_arm_ready as ar
import test_timer_wake as wake
import test_timer_push as push
P,R,B,N,MAX,LIMIT,S,MASK=intr.P,intr.R,intr.B,intr.N,intr.MAX,intr.LIMIT,intr.S,intr.MASK
Q=struct.Struct("<Q")
ROOT=Path(__file__).resolve().parents[1]
def oracle(req,st,cap):
    def reject(c): return c,R.pack(c,0,0,0),st
    if cap<32: return 1,b'',st
    if len(req)!=8 or len(st)!=S: return reject(2)
    g,count=P.unpack_from(st)
    ready,blocked=P.unpack_from(st,S-16)
    if count>N or ready>MASK or blocked>MASK or ready&blocked: return reject(2)
    if Q.unpack(req)[0]!=g: return reject(5)
    if not count: return reject(3)
    rows=list(P.iter_unpack(st[16:16+count*16]))
    tokens=[t for _,t in rows]
    if any(w>LIMIT or not 1<=t<=32 for w,t in rows): return reject(2)
    if len(set(tokens))!=count or any(not blocked&(1<<(t-1)) for t in tokens): return reject(2)
    deadline,token=min(rows,key=lambda row:row[0])
    return 0,R.pack(0,g,token,deadline),st
def check(fn,req,st,cap=32):
    a=B*3+req+B*8
    source=ctypes.create_string_buffer(a,len(a))
    out=ctypes.create_string_buffer(B*(cap+14),cap+14)
    live=ctypes.create_string_buffer(B*7+st+B*5,len(st)+12)
    rc,reply,after=oracle(req,st,cap)
    got=fn(ctypes.addressof(source)+3,len(req),ctypes.addressof(out)+5,cap,ctypes.addressof(live)+7,len(st))
    assert (got,out.raw,live.raw,source.raw)==(rc,B*5+reply+B*(cap+9-len(reply)),B*7+after+B*5,a),(got,rc,req.hex())
    return rc,reply
def edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,6*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as mem:
        base=ctypes.addressof(ctypes.c_char.from_buffer(mem))
        q=Q.pack(MAX); st=intr.state(MAX,[(LIMIT,32),(0,2),(0,1)])
        rq,out,live=base+ps-len(q),base+3*ps-32,base+5*ps-S
        ctypes.memmove(rq,q,len(q)); ctypes.memmove(live,st,S)
        for i in (0,4): assert prot(base+i*ps,ps,mmap.PROT_READ)==0
        for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
        rc,reply,_=oracle(q,st,32)
        assert fn(rq,8,out,32,live,S)==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,S)==st
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,out,32,base+5*ps,0)==2
    return 3
def campaign(fn,arm,expire,interrupt):
    n=0
    for g in (0,1,MAX-1,MAX):
        cases=[intr.state(g,[]),intr.state(g,[(LIMIT,32)],1),
               intr.state(g,[(9,3),(1,2),(1,32)],1),intr.state(g,[(0,32),(0,1)]),
               intr.state(g,[(1,1),(1,1)]),intr.state(g,[(1,33)]),intr.state(g,[(1,0)]),
               intr.state(g,[(1,1),(LIMIT+1,2)]),intr.state(g,[(1,1),(2,2)],blocked=1),
               intr.state(g,[(1,1)],ready=1),intr.state(g,[(1,1)],ready=1<<32),
               intr.state(g,[(1,1)],blocked=(1<<32)|1),intr.state(g,[],declared=129),
               intr.state(g,[(1,t) for t in range(1,33)]),intr.state(g,[(1,1)]*128)]
        for expected in (g,(g+1)&MAX):
            for st in cases:
                for cap in (0,31,32,41):
                    check(fn,Q.pack(expected),st,cap); n+=1
    for qlen in range(17):
        for slen in (0,15,S-1,S,S+1):
            check(fn,(Q.pack(7)+bytes(16))[:qlen],(intr.state(7,[(5,32)])+b'x')[:slen]); n+=1
    rnd=random.Random(0xA1185); mixed=0
    for _ in range(64):
        st=intr.state(0,[],MASK)
        for _ in range(128):
            g,c=P.unpack_from(st); ready,blocked=P.unpack_from(st,S-16)
            rc,reply=check(fn,Q.pack(g),st); mixed+=1
            if ready and (not c or rnd.random()<.55):
                token=rnd.choice([i+1 for i in range(32) if ready&(1<<i)])
                st=ar.check(arm,ar.REQ.pack(g,rnd.randrange(16),token),st)
            elif rnd.random()<.5:
                token=rnd.choice([t for _,t in P.iter_unpack(st[16:16+c*16])])
                st=intr.check(interrupt,P.pack(g,token),st)
            else:
                _,observed_gen,token,deadline=R.unpack(reply)
                assert rc==0 and observed_gen==g
                expected=wake.oracle(P.pack(g,deadline),st,32)
                assert expected[0]==0 and expected[1]==R.pack(0,g+1,token,deadline)
                st=wake.check(expire,P.pack(g,deadline),st)
            assert check(fn,Q.pack(g),st)[0]==5; mixed+=2
        while P.unpack_from(st)[1]:
            g,c=P.unpack_from(st); rc,reply=check(fn,Q.pack(g),st)
            _,_,token,deadline=R.unpack(reply)
            assert rc==0
            assert wake.oracle(P.pack(g,deadline),st,32)[1]==R.pack(0,g+1,token,deadline)
            st=wake.check(expire,P.pack(g,deadline),st); mixed+=2
        assert P.unpack_from(st,S-16)==(MASK,0)
    return n+edges(fn),mixed
def main():
    compiler=Path(sys.argv[1]).resolve()
    out=Path(sys.argv[2]).resolve(); out.mkdir(parents=True,exist_ok=False)
    digest=push.sha(compiler)
    pinned=digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    if not pinned:
        assert len(sys.argv)==4 and sys.argv[3]=='--experimental-965' and digest=='b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd'
    src=ROOT/'src/timer_peek.hepta'; a=src.read_bytes()
    objects={name:push.build(compiler,ROOT/'src'/file,out/(name+'.so')) for name,file in [('peek','timer_peek.hepta'),('arm','timer_arm_ready.hepta'),('wake','timer_wake.hepta'),('interrupt','timer_interrupt.hepta')]}
    good=intr.state(9,[(9,2),(1,32),(1,3)],1)
    controls=[('latest-not-earliest',b'compare.lt(vexp,vbest)',b'compare.gt(vexp,vbest)',good),
              ('unstable-tie',b'compare.lt(vexp,vbest)',b'compare.le(vexp,vbest)',good),
              ('stale',b'compare.eq(gex,gcurr)',b'compare.eq(gcurr,gcurr)',good),
              ('duplicate',b'bool.and(kisblocked,kunique)',b'bool.or(kisblocked,kunique)',intr.state(9,[(3,2),(4,2)])),
              ('missing-blocked',b'bool.and(kisblocked,kunique)',b'bool.or(kisblocked,kunique)',intr.state(9,[(3,2),(4,4)],blocked=2))]
    for name,old,new,st in controls:
        assert a.count(old)==1
        path=out/(name+'.hepta'); path.write_bytes(a.replace(old,new))
        objects[name]=push.build(compiler,path,out/(name+'.so'))
        try: check(push.bind(out/(name+'.so')),Q.pack(8 if name=='stale' else 9),st)
        except AssertionError: pass
        else: raise AssertionError(name+' escaped oracle')
    n,mixed=campaign(*(push.bind(out/(name+'.so')) for name in ('peek','arm','wake','interrupt')))
    report=dict(peek_calls=n,mixed_observation_arm_expiry_interrupt_calls=mixed,negative_controls=len(controls),objects=objects,compiler=digest,locked_compiler=pinned,exclusive_owner_required=True,state_read_only=True,actual_timer_programming=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
