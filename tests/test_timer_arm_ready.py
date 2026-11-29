#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ready -> blocked + timer append, exact exclusive-owner ABI; paired expiry."""
import ctypes, json, mmap, random, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_timer_wake as wake
import test_timer_push as push
P,R,B,N,MAX,LIMIT,S,MASK=wake.P,wake.R,wake.B,wake.N,wake.MAX,wake.LIMIT,wake.S,wake.MASK
REQ=push.REQ
ROOT=Path(__file__).resolve().parents[1]
def oracle(req,st,cap):
    def reject(c): return c,R.pack(c,0,0,0),st
    if cap<32: return 1,b'',st
    if len(req)!=24 or len(st)!=S: return reject(2)
    expected,deadline,token=REQ.unpack(req)
    g,count=P.unpack_from(st)
    ready,blocked=P.unpack_from(st,S-16)
    if deadline>LIMIT or not 1<=token<=32 or count>N or ready>MASK or blocked>MASK or ready&blocked: return reject(2)
    if expected!=g: return reject(5)
    rows=list(P.iter_unpack(st[16:16+count*16]))
    tokens=[t for _,t in rows]
    if any(w>LIMIT or not 1<=t<=32 for w,t in rows): return reject(2)
    if len(set(tokens))!=count or any(not blocked&(1<<(t-1)) for t in tokens): return reject(2)
    bit=1<<(token-1)
    if not ready&bit: return reject(2)
    if g==MAX: return reject(6)
    # Distinct blocked tasks plus the ready token imply count<=31, not just count<128.
    after=bytearray(st)
    P.pack_into(after,0,g+1,count+1)
    P.pack_into(after,16+count*16,deadline,token)
    P.pack_into(after,S-16,ready&~bit,blocked|bit)
    return 0,R.pack(0,g+1,token,deadline),bytes(after)
def check(fn,req,st,cap=32):
    a=B*3+req+B*8
    source=ctypes.create_string_buffer(a,len(a))
    out=ctypes.create_string_buffer(B*(cap+14),cap+14)
    live=ctypes.create_string_buffer(B*7+st+B*5,len(st)+12)
    rc,reply,after=oracle(req,st,cap)
    got=fn(ctypes.addressof(source)+3,len(req),ctypes.addressof(out)+5,cap,ctypes.addressof(live)+7,len(st))
    assert (got,out.raw,live.raw,source.raw)==(rc,B*5+reply+B*(cap+9-len(reply)),B*7+after+B*5,a),(got,rc,req.hex())
    return ctypes.string_at(ctypes.addressof(live)+7,len(st))
def edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]; prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,6*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as mem:
        base=ctypes.addressof(ctypes.c_char.from_buffer(mem))
        q=REQ.pack(7,5,32); st=wake.state(7,[(5,t) for t in range(1,32)],1<<31)
        rq,out,live=base+ps-24,base+3*ps-32,base+5*ps-S
        ctypes.memmove(rq,q,24); ctypes.memmove(live,st,S)
        assert prot(base,ps,mmap.PROT_READ)==0
        for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
        rc,reply,after=oracle(q,st,32)
        assert fn(rq,24,out,32,live,S)==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,S)==after
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,out,32,base+5*ps,0)==2
    return 3
def campaign(fn,expire):
    n=0
    for g in (0,1,MAX-1,MAX):
        cases=[wake.state(g,[],MASK),wake.state(g,[(2,2)],1),wake.state(g,[(1,1),(2,1)],2),
            wake.state(g,[(1,33)],1),wake.state(g,[(1,0)],1),wake.state(g,[(LIMIT+1,2)],1),
            wake.state(g,[(1,2)],1,blocked=0),wake.state(g,[],1,blocked=1),wake.state(g,[],1<<32),
            wake.state(g,[],1,blocked=1<<32),wake.state(g,[],1,declared=129),
            wake.state(g,[(1,t) for t in range(1,32)],1<<31),wake.state(g,[(1,1)]*128,2),
            wake.state(g,[],0)]
        for expected in (g,(g+1)&MAX):
            for st in cases:
                for d in (0,5,LIMIT,LIMIT+1):
                    for token in (0,1,32,33,MAX):
                        for cap in (0,31,32,41):
                            check(fn,REQ.pack(expected,d,token),st,cap); n+=1
    for qlen in range(33):
        for slen in (0,15,S-1,S,S+1):
            check(fn,(REQ.pack(7,5,32)+bytes(32))[:qlen],(wake.state(7,[],MASK)+b'x')[:slen]); n+=1
    rnd=random.Random(0xA1183); mixed=0
    for _ in range(80):
        st=wake.state(0,[],MASK)
        for _ in range(100):
            g,c=P.unpack_from(st)
            ready,blocked=P.unpack_from(st,S-16)
            if ready and (not c or rnd.random()<.58):
                token=rnd.choice([i+1 for i in range(32) if ready&(1<<i)])
                q=REQ.pack(g,rnd.randrange(10),token)
                st=check(fn,q,st); check(fn,q,st)
                mixed+=2
            else:
                q=P.pack(g,9)
                st=wake.check(expire,q,st); wake.check(expire,q,st)
                mixed+=2
        while P.unpack_from(st)[1]:
            st=wake.check(expire,P.pack(P.unpack_from(st)[0],9),st); mixed+=1
        assert P.unpack_from(st,S-16)==(MASK,0)
    return n+edges(fn),mixed
def main():
    compiler=Path(sys.argv[1]).resolve()
    out=Path(sys.argv[2]).resolve(); out.mkdir(parents=True,exist_ok=False)
    digest=push.sha(compiler)
    pinned=digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    if not pinned:
        assert len(sys.argv)==4 and sys.argv[3]=='--experimental-965' and digest=='b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd'
    src=ROOT/'src/timer_arm_ready.hepta'; a=src.read_bytes()
    assert a.split(b'fn row_offset(',1)[1]==(ROOT/'src/timer_pop.hepta').read_bytes().split(b'fn row_offset(',1)[1]
    objects={'arm':push.build(compiler,src,out/'arm.so'),'wake':push.build(compiler,ROOT/'src/timer_wake.hepta',out/'wake.so')}
    good=wake.state(9,[],MASK)
    controls=[('lost-ready',b'call(ps,pro,new_ready)',b'call(ps,pro,pready)',good),
              ('lost-blocked',b'call(ps,pbo,new_blocked)',b'call(ps,pbo,pblocked)',good),
              ('lost-generation',b'int.add.wrap(pgen,pone)',b'int.mul.wrap(pgen,pone)',good),
              ('duplicate',b'bool.and(kisblocked,kunique)',b'bool.or(kisblocked,kunique)',wake.state(9,[(3,2),(4,2)],1<<31)),
              ('not-ready',b'compare.eq(epresent,ebit)',b'compare.eq(epresent,epresent)',wake.state(9,[],0))]
    for name,old,new,st in controls:
        assert a.count(old)==1
        path=out/(name+'.hepta'); path.write_bytes(a.replace(old,new))
        objects[name]=push.build(compiler,path,out/(name+'.so'))
        try: check(push.bind(out/(name+'.so')),REQ.pack(9,9,32),st)
        except AssertionError: pass
        else: raise AssertionError(name+' escaped oracle')
    n,mixed=campaign(push.bind(out/'arm.so'),push.bind(out/'wake.so'))
    report=dict(arm_calls=n,arm_wake_replay_calls=mixed,negative_controls=len(controls),objects=objects,compiler=digest,locked_compiler=pinned,exclusive_owner_required=True,actual_task_wake=False,actual_running_task_sleep=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
