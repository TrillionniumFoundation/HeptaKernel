#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Descriptor-generation bound native acquisition over a serialized two-table snapshot."""
import ctypes as C
import itertools
import json
import random
import runpy
import struct
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE=runpy.run_path(str(ROOT/"tests/test_vfs_fd_cross_table_reissue.py"))
build,bind,sha,Lease=(BASE[k] for k in ("build","bind","sha","Lease"))
H,ROW,Q,R,L,OP,CLOSE=(struct.Struct("<"+str(n)+"Q") for n in (10,4,6,5,5,3,2))
MAX=(1<<64)-1
def oracle(q,s,cap):
    if cap<40:return 1,b"",s
    bad=2,R.pack(2,0,0,0,0),s
    if len(q)!=48 or len(s)<80:return bad
    dom,idx,gen,oid,expected,slot=Q.unpack(q)
    fa,fb,na,nb,mode,obj,n,a,b,ep=H.unpack_from(s)
    if not fa or not fb or fa==fb or max(na,nb)>64 or len(s)!=80+32*(na+nb):return bad
    if mode not in (1,2,3) or not obj or not 1<=n<=64 or max(a,b)>ep or (a and a==b) or ep==MAX:return bad
    rows=list(ROW.iter_unpack(s[80:]))
    if any(res or md>3 or bool(o)!=bool(md) or (o==obj and md!=mode) for _,o,md,res in rows):return bad
    if sum(o==obj for _,o,_,_ in rows)!=n:return bad
    if dom not in (fa,fb) or idx >= (na if dom==fa else nb) or oid!=obj or expected!=ep or slot>1 or (a,b)[slot]:return bad
    row=rows[idx+(0 if dom==fa else na)]
    if row[:2]!=(gen,oid):return bad
    tokens=[a,b];tokens[slot]=ep+1
    return 0,R.pack(0,obj,ep+1,gen,dom),H.pack(fa,fb,na,nb,mode,obj,n,*tokens,ep+1)+s[80:]
def check(fn,q,s,cap=48):
    prefix=b"q"*3+q+b"Q"*7
    src=C.create_string_buffer(prefix,len(prefix))
    out=C.create_string_buffer(b"d"*(cap+12),cap+12)
    live=C.create_string_buffer(b"L"*7+s+b"R"*5,len(s)+12)
    rc,rep,after=oracle(q,s,cap)
    got=fn(C.addressof(src)+3,len(q),C.addressof(out)+5,cap,C.addressof(live)+7,len(s))
    assert (got,src.raw,out.raw,live.raw)==(rc,prefix,b"d"*5+rep+b"d"*(cap+7-len(rep)),b"L"*7+after+b"R"*5),("native",q.hex(),got,rc)
    return rc,after
def state(rows,split,mode=1,oid=101,tokens=(0,0),ep=7,n=None):
    if n is None:n=sum(x[1]==oid for x in rows)
    return H.pack(41,42,split,len(rows)-split,mode,oid,n,*tokens,ep)+b"".join(ROW.pack(*row) for row in rows)
def campaign(fn):
    rng=random.Random(0xB0A);calls=0
    for _ in range(256):
        na,nb=rng.randrange(1,65),rng.randrange(1,65)
        dom=rng.choice((41,42));idx=rng.randrange(na if dom==41 else nb)
        pos=idx+(0 if dom==41 else na);mode=rng.randrange(1,4)
        rows=[(rng.randrange(1,99),0,0,0) for i in range(na+nb)]
        gen=rng.randrange(1,MAX); rows[pos]=(gen,101,mode,0)
        # Include unrelated objects and up to 64 real aliases.
        for i in rng.sample([i for i in range(len(rows)) if i!=pos],min(8,len(rows)-1)):
            rows[i]=(i+1,101 if i%2 else 102,mode if i%2 else 3,0)
        ep=rng.choice((0,7,MAX-1));slot=rng.randrange(2)
        s=state(rows,na,mode=mode,ep=ep);q=Q.pack(dom,idx,gen,101,ep,slot)
        rc,u=check(fn,q,s); assert rc==0;calls+=1
        assert check(fn,q,u)==(2,u);calls+=1
        for i,value in ((0,43),(1,MAX),(2,gen-1),(3,102),(4,(ep+1)&MAX),(5,2)):
            v=list(Q.unpack(q));v[i]=value
            assert check(fn,Q.pack(*v),s)==(2,s);calls+=1
        for cap in (0,39,40):
            check(fn,q,s,cap);calls+=1
        for bad in (s[:-1],s+b"x",state(rows,na,mode=mode,ep=ep,n=0),state(rows,na,mode=mode,ep=MAX),state(rows,na,mode=mode,ep=7,tokens=(4,4))):
            assert check(fn,q,bad)==(2,bad);calls+=1
        # Selected row belongs to another valid object, even though the ledger
        # still has a live alias in the other table.
        other=na if dom==41 else 0
        rr=list(rows);rr[pos]=(gen,102,mode,0);rr[other]=(5,101,mode,0)
        bad=state(rr,na,mode=mode,ep=ep)
        assert check(fn,q,bad)==(2,bad);calls+=1
    return calls
def composed(fn, reissue, close, borrow, hold):
    close_check=runpy.run_path(str(ROOT/"tests/test_vfs_fd_final_close.py"))["check"]
    attempts=0
    for dom,mode,rev in itertools.product((41,42),(1,2,3),(False,True)):
        k=dom-41;start=80+32*k
        # Simultaneous terminal row-generation and epoch boundaries.
        rows=[(0,0,0,0),(0,0,0,0)];rows[k]=(MAX-2,0,0,0)
        s=state(rows,1,mode=mode,ep=MAX-3)
        rc,s=BASE["check"](reissue,BASE["Q"].pack(101,102,MAX-3,dom,0,MAX-2,mode),s)
        assert rc==0
        for slot in ((1,0) if rev else (0,1)):
            ep=H.unpack_from(s)[9]
            q=Q.pack(dom,0,MAX-1,102,ep,slot)
            old=Q.pack(dom,0,MAX-2,102,ep,slot)
            assert check(fn,old,s)==(2,s);attempts+=1
            rc,s=check(fn,q,s);assert rc==0;attempts+=1
        assert sorted(H.unpack_from(s)[7:9])==[MAX-1,MAX]
        assert BASE["BASE"]["check"](hold,s)==(0,1-k,k,2,0)
        cleared=close_check(close,CLOSE.pack(0,MAX-1),s[start:start+32])
        assert cleared==ROW.pack(MAX,0,0,0)
        ledger=Lease(borrow,s[40:80]);assert ledger.check(OP.pack(2,102,0))[4]==0
        s=s[:40]+ledger.state+s[80:start]+cleared+s[start+32:]
        assert BASE["BASE"]["check"](hold,s)==(0,0,0,2,0)
        for j,t in enumerate((MAX,MAX-1) if rev else (MAX-1,MAX)):
            assert ledger.check(OP.pack(1,102,t))[4]==j
        s=s[:40]+ledger.state+s[80:]
        assert BASE["BASE"]["check"](hold,s)==(0,0,0,0,1)
        assert check(fn,Q.pack(dom,0,MAX-1,102,MAX,0),s)==(2,s);attempts+=1
    return attempts
def closed_alias(fn,close,borrow,hold):
    close_check=runpy.run_path(str(ROOT/"tests/test_vfs_fd_final_close.py"))["check"]
    calls=0
    for k,mode,slot in itertools.product((0,1),(1,2,3),(0,1)):
        rows=[(7,101,mode,0),(19,101,mode,0)]
        s=state(rows,1,mode=mode)
        gen=rows[k][0];dom=41+k;start=80+32*k
        # Acquire against the live selected descriptor, then close that row
        # while its peer still keeps the object alive.
        rc,s=check(fn,Q.pack(dom,0,gen,101,7,slot),s);assert rc==0;calls+=1
        cleared=close_check(close,CLOSE.pack(0,gen),s[start:start+32])
        ledger=Lease(borrow,s[40:80])
        assert ledger.check(OP.pack(2,101,1))[4]==0
        s=s[:40]+ledger.state+s[80:start]+cleared+s[start+32:]
        assert BASE["BASE"]["check"](hold,s)==(0,k,1-k,1,0)
        # The older object-only interface cannot distinguish the dead row.
        # Demonstrate this on an independent ledger copy, not the live state.
        unbound=Lease(borrow,s[40:80])
        assert unbound.check(OP.pack(0,101,1-slot))[3]==9
        assert unbound.state!=s[40:80]
        # Even with a current epoch and another live alias, the dead descriptor
        # cannot be the source of a new borrow.
        assert check(fn,Q.pack(dom,0,gen,101,8,1-slot),s)==(2,s);calls+=1
        assert check(fn,Q.pack(dom,0,gen+1,101,8,1-slot),s)==(2,s);calls+=1
        rc,s=check(fn,Q.pack(42-k,0,rows[1-k][0],101,8,1-slot),s);assert rc==0;calls+=1
        assert BASE["BASE"]["check"](hold,s)==(0,k,1-k,2,0)
        ledger=Lease(borrow,s[40:80])
        for tok in (8,9):assert ledger.check(OP.pack(1,101,tok))[4]==0
        s=s[:40]+ledger.state+s[80:]
        assert BASE["BASE"]["check"](hold,s)==(0,k,1-k,0,0)
    return calls

def main():
    compiler,out=(Path(x).resolve() for x in sys.argv[1:])
    out.mkdir(parents=True)
    assert sha(compiler)=="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    subs=dict(bound="vfs_fd_bound_borrow",reissue="vfs_fd_cross_table_reissue",close="vfs_fd_final_close",borrow="vfs_fd_two_borrow",hold="vfs_fd_cross_table_hold")
    objs={k:build(compiler,ROOT/"src"/(v+".hepta"),out/(k+".so")) for k,v in subs.items()}
    fn=bind(out/"bound.so")
    calls=campaign(fn)
    composed_calls=composed(fn,*(bind(out/(k+".so")) for k in ("reissue","close","borrow","hold")))
    alias_calls=closed_alias(fn,*(bind(out/(k+".so")) for k in ("close","borrow","hold")))
    rows=[(7,101,1,0),(7,101,1,0)]
    s=state(rows,1);q=Q.pack(41,0,7,101,7,0)
    src=(ROOT/"src/vfs_fd_bound_borrow.hepta").read_text()
    mutants=(
        ("ignore-generation","compare.eq(ag,pgen)","compare.eq(ag,ag)",Q.pack(41,0,6,101,7,0),s),
        ("ignore-object","compare.eq(ao,pobj)","compare.eq(ao,ao)",q,state([(7,102,1,0),(7,101,1,0)],1)),
        ("ignore-epoch","compare.eq(dv4,ep)","compare.eq(dv4,dv4)",Q.pack(41,0,7,101,6,0),s),
        ("ignore-count","compare.eq(sum,sc)","compare.eq(sum,sum)",q,state(rows,1,n=1)),
        ("ignore-vacancy","compare.eq(selected,dz)","compare.eq(selected,selected)",q,state(rows,1,tokens=(4,0))),
        ("skip-write","call(kt,koff,issued)","call(kt,koff,kz)",q,s),
    )
    for name,old,new,request,snapshot in mutants:
        assert src.count(old)==1
        p=out/(name+".hepta");p.write_text(src.replace(old,new))
        objs[name]=build(compiler,p,out/(name+".so"))
        try:check(bind(out/(name+".so")),request,snapshot)
        except AssertionError as e:assert e.args[0][0]=="native"
        else:raise AssertionError("undetected "+name)
    report=dict(guarded_calls=calls,terminal_composed_attempts=composed_calls,terminal_chains=12,closed_alias_attempts=alias_calls,unbound_contrast_cases=12,compiled_controls=len(mutants),objects=objs,serialized_only=True,full_linux_acceptance="HOLD")
    (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k!="objects"},sort_keys=True))
if __name__=="__main__":main()
