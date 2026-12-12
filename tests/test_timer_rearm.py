#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native exact-generation indexed rearm; exclusive-owner ABI only."""
import ctypes, json, mmap, random, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_timer_pop as pop
import test_timer_push as push
import test_timer_cancel as cancel
Q=push.REQ
P,R,N,S,MAX,B=pop.PAIR,pop.RESULT,pop.N,pop.STATE_BYTES,pop.GEN_MAX,pop.POISON
ROOT=Path(__file__).resolve().parents[1]
def oracle(req,st,cap):
    def reject(code):
        return code,R.pack(code,0,0,0),st
    if cap<R.size: return 1,b'',st
    if len(req)!=Q.size or len(st)!=S: return reject(2)
    expected,index,deadline=Q.unpack(req)
    gen,count=P.unpack_from(st)
    if index>=N or count>N or deadline>pop.LIMIT: return reject(2)
    if expected!=gen: return reject(5)
    if not count: return reject(3)
    rows=list(P.iter_unpack(st[16:16+count*16]))
    if any(t>pop.LIMIT or k==0 for t,k in rows): return reject(2)
    if index>=count: return reject(4)
    if gen==MAX: return reject(6)
    when,token=rows[index]
    rows[index]=(deadline,token)
    return 0,R.pack(0,gen+1,token,when),P.pack(gen+1,count)+b''.join(P.pack(*r) for r in rows)+st[16+count*16:]
def check(fn,req,st,cap=32):
    source=ctypes.create_string_buffer(B*3+req+B*8,len(req)+11)
    out=ctypes.create_string_buffer(B*(cap+14),cap+14)
    live=ctypes.create_string_buffer(B*7+st+B*5,len(st)+12)
    expect,reply,after=oracle(req,st,cap)
    got=fn(ctypes.addressof(source)+3,len(req),ctypes.addressof(out)+5,cap,ctypes.addressof(live)+7,len(st))
    assert (got,out.raw,live.raw,source.raw)==(expect,B*5+reply+B*(cap+9-len(reply)),B*7+after+B*5,B*3+req+B*8),(got,expect,req.hex())
    return after
def boundary(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
    prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,ps*6,prot=mmap.PROT_READ|mmap.PROT_WRITE) as mem:
        base=ctypes.addressof(ctypes.c_char.from_buffer(mem))
        req=Q.pack(7,127,0); st=pop.state(7,[(i,i+1) for i in range(N)])
        rq,out,live=base+ps-len(req),base+3*ps-32,base+5*ps-S
        ctypes.memmove(rq,req,len(req)); ctypes.memmove(live,st,S)
        assert prot(base,ps,mmap.PROT_READ)==0
        for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
        rc,reply,after=oracle(req,st,32)
        assert fn(rq,len(req),out,32,live,S)==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,S)==after
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,out,32,base+5*ps,0)==2
    return 3
def campaign(fn,append,remove,delete):
    n=0
    for g in (0,1,MAX-1,MAX):
        for expected in (g,(g+1)&MAX):
            for i in (0,1,2,63,127,128,MAX):
                for rows in ([],[(2,8)],[(9,7),(1,7),(1,7)],[(1,2),(pop.LIMIT+1,3)],[(1,2),(0,0)],[(j,j+1) for j in range(N)]):
                    for cap in (0,31,32,41):
                        for deadline in (0,2,pop.LIMIT,pop.LIMIT+1):
                            check(fn,Q.pack(expected,i,deadline),pop.state(g,rows),cap); n+=1
    for length in range(33):
        for slen in (0,15,S-1,S,S+1):
            check(fn,(Q.pack(0,1,2)+bytes(24))[:length],(pop.state(0,[(2,3)])+b'x')[:slen]);n+=1
    for count in (129,MAX):
        check(fn,Q.pack(0,0,1),pop.state(0,[],count));n+=1
    rnd=random.Random(0xA11780)
    mixed=0
    for trace in range(40):
        st=pop.state(0,[])
        for step in range(220):
            g,c=P.unpack_from(st)
            choice=rnd.randrange(4)
            if not c or (choice==0 and c<N):
                req=push.REQ.pack(g,rnd.randrange(10),rnd.randrange(1,5))
                st=push.check(append,req,st)
                push.check(append,req,st)
            elif choice==1:
                req=P.pack(g,9)
                st=pop.check(remove,req,st,32)
                pop.check(remove,req,st,32)
            elif choice==2:
                req=P.pack(g,rnd.randrange(c))
                st=cancel.check(delete,req,st)
                cancel.check(delete,req,st)
            else:
                req=Q.pack(g,rnd.randrange(c),rnd.randrange(10))
                st=check(fn,req,st)
                check(fn,req,st)
            mixed+=2
        while P.unpack_from(st)[1]:
            g,c=P.unpack_from(st)
            st=cancel.check(delete,P.pack(g,rnd.randrange(c)),st);mixed+=1
    return n+boundary(fn),mixed
def main():
    compiler=Path(sys.argv[1]).resolve()
    out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=push.sha(compiler)
    pinned=digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    if not pinned:
        assert len(sys.argv)==4 and sys.argv[3]=='--experimental-965' and digest=='b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd'
    src=ROOT/'src/timer_rearm.hepta'; a=src.read_bytes()
    reports={}
    for label,old,new in [('mutant-deadline',b'call(fs,row,fdeadline)',b'call(fs,row,old_exp)'),('mutant-generation',b'int.add.wrap(fgen,fone)',b'int.mul.wrap(fgen,fone)')]:
        assert a.count(old)==1
        path=out/(label+'.hepta');path.write_bytes(a.replace(old,new))
        reports[label]=push.build(compiler,path,out/(label+'.so'))
        try: check(push.bind(out/(label+'.so')),Q.pack(9,1,7),pop.state(9,[(3,1),(4,2),(5,3)]))
        except AssertionError: pass
        else: raise AssertionError(label+' escaped independent oracle')
    for label,path in [('rearm',src),('push',ROOT/'src/timer_push.hepta'),('pop',ROOT/'src/timer_pop.hepta'),('cancel',ROOT/'src/timer_cancel.hepta')]:
        reports[label]=push.build(compiler,path,out/(label+'.so'))
    n,m=campaign(*(push.bind(out/(x+'.so')) for x in ('rearm','push','pop','cancel')))
    report=dict(rearm_calls=n,mixed_calls=m,negative_controls=2,objects=reports,compiler=digest,locked_compiler=pinned,exclusive_owner_required=True,actual_task_wake=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
