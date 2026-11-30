#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native two-table descriptor reissue after both aliases and leases drain."""
import ctypes as C
import json
import os
import random
import runpy
import struct
import sys
import tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
BASE=runpy.run_path(str(ROOT/"tests/test_vfs_fd_cross_table_hold.py"))
build,bind,sha,Lease=(BASE[k] for k in ("build","bind","sha","Lease"))
H,R,ROW,Q,L,OP,CLOSE=(struct.Struct("<"+str(n)+"Q") for n in (10,5,4,7,5,3,2))
MAX=(1<<64)-1
OID=101

def state(a,b,ledger=(OID,0,0,0,7),ids=(41,42),mode=1):
    return H.pack(*ids,len(a),len(b),mode,*ledger)+b"".join(ROW.pack(*x) for x in a+b)

def oracle(q,s,cap):
    if cap<40: return 1,b"",s
    bad=2,R.pack(2,0,0,0,0),s
    if len(q)!=56 or len(s)<80: return bad
    old,new,epoch,dom,idx,gen,mode=Q.unpack(q)
    fa,fb,na,nb,om,obj,aliases,a,b,ep=H.unpack_from(s)
    if not fa or not fb or fa==fb or max(na,nb)>64 or len(s)!=80+32*(na+nb): return bad
    if om not in (1,2,3) or not obj or aliases or a or b or ep>=MAX-2: return bad
    if old!=obj or new<=old or epoch!=ep or dom not in (fa,fb) or gen>=MAX-1 or mode not in (1,2,3): return bad
    rows=list(ROW.iter_unpack(s[80:]))
    if any(o in (old,new) or res or md>3 or bool(o)!=bool(md) for _,o,md,res in rows): return bad
    if idx >= (na if dom==fa else nb): return bad
    slot=idx+(0 if dom==fa else na)
    if rows[slot]!=(gen,0,0,0): return bad
    rows[slot]=(gen+1,new,mode,0)
    result=H.pack(fa,fb,na,nb,mode,new,1,0,0,ep+1)+b"".join(ROW.pack(*x) for x in rows)
    return 0,R.pack(0,new,ep+1,gen+1,dom),result

def check(fn,q,s,cap=48):
    original=b"q"*3+q+b"Q"*7
    src=C.create_string_buffer(original,len(original))
    out=C.create_string_buffer(b"d"*(cap+12),cap+12)
    buf=C.create_string_buffer(b"L"*7+s+b"R"*5,len(s)+12)
    rc,rep,updated=oracle(q,s,cap)
    actual=fn(C.addressof(src)+3,len(q),C.addressof(out)+5,cap,C.addressof(buf)+7,len(s))
    assert (actual,src.raw,out.raw,buf.raw)==(rc,original,b"d"*5+rep+b"d"*(cap+7-len(rep)),b"L"*7+updated+b"R"*5),("native",actual,rc,q.hex(),s[:80].hex())
    return rc,updated

def campaign(fn):
    rng=random.Random(0xFA21)
    calls=accepted=0
    for _ in range(256):
        na,nb=rng.randrange(1,65),rng.randrange(1,65)
        a=[(rng.randrange(32),0,0,0) for _ in range(na)]
        b=[(rng.randrange(32),0,0,0) for _ in range(nb)]
        dom=rng.choice((41,42)); part=a if dom==41 else b
        idx=rng.randrange(len(part)); gen=part[idx][0]
        other=b if dom==41 else a
        other[rng.randrange(len(other))]=(19,77,3,0)
        ep=rng.choice((0,7,MAX-3))
        q=Q.pack(OID,OID+1,ep,dom,idx,gen,rng.randrange(1,4))
        s=state(a,b,(OID,0,0,0,ep))
        rc,u=check(fn,q,s); assert rc==0
        accepted+=1; calls+=1
        assert check(fn,q,u)[0]==2; calls+=1
        for k,val in ((0,99),(1,OID),(2,(ep+1)&MAX),(3,43),(4,len(part)),(5,gen+1),(6,0)):
            fields=list(Q.unpack(q));fields[k]=val
            assert check(fn,Q.pack(*fields),s)[0]==2;calls+=1
        for k,val in ((0,42),(2,65),(4,0),(5,0),(6,1),(7,1),(8,1),(9,MAX)):
            h=list(H.unpack_from(s));h[k]=val
            assert check(fn,q,H.pack(*h)+s[80:])[0]==2;calls+=1
        for cap in (0,39,40):
            check(fn,q,s,cap);calls+=1
        for malformed in (s[:-1],s+b"x",s[:79]):
            assert check(fn,q,malformed)[0]==2;calls+=1
    return calls,accepted

def composed(fn,borrow,close,hold):
    calls=0
    with tempfile.TemporaryDirectory() as tmp:
        a=Path(tmp)/"old";b=Path(tmp)/"new"
        a.write_bytes(b"old");b.write_bytes(b"new")
        for i in range(24):
            fd=os.open(a,os.O_RDONLY); peer=os.dup(fd)
            assert os.read(fd,1)==b"o" and os.read(peer,1)==b"l"
            tables=[C.create_string_buffer(ROW.pack(7,OID,1,0),32),
                    C.create_string_buffer(ROW.pack(19,OID,1,0),32)]
            ledger=Lease(borrow,L.pack(OID,2,0,0,0))
            toks=[ledger.check(OP.pack(0,OID,j))[3] for j in range(2)]
            dom=41+i%2
            gen=8 if dom==41 else 20
            def snap():
                return H.pack(41,42,1,1,1,*L.unpack(ledger.state))+b"".join(t.raw for t in tables)
            def attempt(expected):
                nonlocal calls
                ep=L.unpack(ledger.state)[4]
                q=Q.pack(OID,OID+1,ep,dom,0,gen,1)
                rc,new=check(fn,q,snap());calls+=1
                assert rc==expected
                return new
            attempt(2)
            for j in (i%2,1-i%2):
                req=C.create_string_buffer(CLOSE.pack(0,(7,19)[j]))
                rep=C.create_string_buffer(40)
                assert close(C.addressof(req),16,C.addressof(rep),40,C.addressof(tables[j]),32)==0
                assert R.unpack(rep.raw)==(0,0,OID,(8,20)[j],0)
                ledger.check(OP.pack(2,OID,int(ROW.unpack(tables[1-j].raw)[1]==OID)))
                os.close((fd,peer)[j])
                attempt(2)
            ledger.check(OP.pack(1,OID,toks[0]));attempt(2)
            ledger.check(OP.pack(1,OID,toks[1]))
            assert BASE["check"](hold,snap())==(0,0,0,0,1)
            new=attempt(0)
            assert BASE["check"](hold,new)==(0,int(dom==41),int(dom==42),0,0)
            newfd=os.open(b,os.O_RDONLY)
            try:
                assert newfd==min(fd,peer) and os.read(newfd,3)==b"new"
            finally: os.close(newfd)
            newledger=Lease(borrow,new[40:80])
            assert newledger.check(OP.pack(1,OID,toks[0]))[1]!=0
            token=newledger.check(OP.pack(0,OID+1,0))[3]
            assert token>max(toks)
            assert newledger.check(OP.pack(1,OID+1,toks[1]))[1]!=0
            assert newledger.check(OP.pack(1,OID+1,token))[1]==0
            # Actual native close on the newly issued row: its old generation
            # must not revoke the replacement. Then consume the new receipt.
            close_check=runpy.run_path(str(ROOT/"tests/test_vfs_fd_final_close.py"))["check"]
            k=0 if dom==41 else 1
            row=new[80+32*k:112+32*k]
            assert close_check(close,CLOSE.pack(0,gen),row)==row
            cleared=close_check(close,CLOSE.pack(0,gen+1),row)
            assert cleared==ROW.pack(gen+2,0,0,0)
            assert newledger.check(OP.pack(2,OID+1,0))[4]==1
            final=H.pack(41,42,1,1,1,*L.unpack(newledger.state))+new[80:80+32*k]+cleared+new[112+32*k:]
            assert BASE["check"](hold,final)==(0,0,0,0,1)
    return calls

def chains(fn, borrow, close, hold):
    """Carry the returned close/lease/slot bytes forward without reseeding."""
    close_check = runpy.run_path(str(ROOT/"tests/test_vfs_fd_final_close.py"))["check"]
    calls = linux_reuses = 0
    with tempfile.TemporaryDirectory() as tmp:
        paths = [Path(tmp)/str(i) for i in range(2)]
        for i, p in enumerate(paths):
            p.write_bytes(bytes((32+i, 34+i)))
        for seed in range(8):
            s = state([(seed,0,0,0)], [(seed+9,0,0,0)])
            prior = None
            last_tokens = ()
            prior_fd = None
            last_generations = [None, None]
            for turn in range(32):
                k = (seed+turn)%2
                dom = 41+k
                start = 80+32*k
                row = s[start:start+32]
                gen = ROW.unpack(row)[0]
                old, aliases, t0, t1, ep = L.unpack_from(s,40)
                assert (aliases,t0,t1)==(0,0,0)
                q = Q.pack(old,old+1,ep,dom,0,gen,1)
                if prior is not None:
                    # Change proposed old/new IDs to today's valid pair, keep
                    # the actual prior lease epoch: refusal still holds.
                    past_ep = Q.unpack(prior)[2]
                    assert check(fn,Q.pack(old,old+1,past_ep,dom,0,gen,1),s)==(2,s)
                    calls += 1
                rc,new = check(fn,q,s)
                calls += 1
                assert rc==0 and new[start:start+32]==ROW.pack(gen+1,old+1,1,0)
                assert check(fn,q,new)==(2,new)
                calls += 1
                assert BASE["check"](hold,new)==(0,1-k,k,0,0)
                led = Lease(borrow,new[40:80])
                toks = [led.check(OP.pack(0,old+1,j))[3] for j in range(2)]
                assert ep < toks[0] < toks[1]
                live = new[start:start+32]
                past_gen = last_generations[k]
                if past_gen is not None:
                    assert close_check(close,CLOSE.pack(0,past_gen),live)==live
                for tok in last_tokens:
                    assert led.check(OP.pack(1,old+1,tok))[1]!=0
                cleared = close_check(close,CLOSE.pack(0,gen+1),live)
                assert cleared==ROW.pack(gen+2,0,0,0)
                led.check(OP.pack(2,old+1,0))
                s = new[:40]+led.state+new[80:start]+cleared+new[start+32:]
                for j in range(2):
                    e = L.unpack_from(s,40)[4]
                    req = Q.pack(old+1,old+2,e,dom,0,gen+2,1)
                    assert check(fn,req,s)==(2,s)
                    calls += 1
                    assert led.check(OP.pack(1,old+1,toks[j]))[1]==0
                    s = s[:40]+led.state+s[80:]
                assert BASE["check"](hold,s)==(0,0,0,0,1)
                prior, last_tokens, last_generations[k] = q, toks, gen+1

                fd = os.open(paths[turn%2],os.O_RDONLY)
                try:
                    if prior_fd is not None:
                        assert fd==prior_fd
                        linux_reuses += 1
                    prior_fd = fd
                    assert os.read(fd,2)==bytes((32+turn%2,34+turn%2))
                finally:
                    os.close(fd)
    return calls,linux_reuses


def terminal_boundary(fn, borrow, close, hold):
    close_check = runpy.run_path(str(ROOT/"tests/test_vfs_fd_final_close.py"))["check"]
    for dom in (41,42):
        for gen in (MAX-2,MAX-1,MAX):
            k = dom-41
            rows = [(0,0,0,0),(0,0,0,0)]
            rows[k] = (gen,0,0,0)
            s = state(rows[:1],rows[1:])
            q = Q.pack(OID,OID+1,7,dom,0,gen,1)
            rc,new = check(fn,q,s)
            if gen>=MAX-1:
                assert (rc,new)==(2,s)
                continue
            assert rc==0
            assert BASE["check"](hold,new)==(0,1-k,k,0,0)
            start = 80+32*k
            old = new[start:start+32]
            assert old==ROW.pack(MAX-1,OID+1,1,0)
            cleared = close_check(close,CLOSE.pack(0,MAX-1),old)
            assert cleared==ROW.pack(MAX,0,0,0)
            ledger = Lease(borrow,new[40:80])
            assert ledger.check(OP.pack(2,OID+1,0))[4]==1
            final = new[:40]+ledger.state+new[80:start]+cleared+new[start+32:]
            assert BASE["check"](hold,final)==(0,0,0,0,1)
    return 6

def epoch_boundary(fn, borrow, close, hold):
    close_check=runpy.run_path(str(ROOT/"tests/test_vfs_fd_final_close.py"))["check"]
    for dom in (41,42):
        for ep in (MAX-3,MAX-2,MAX-1,MAX):
            s=state([(7,0,0,0)],[(7,0,0,0)],(OID,0,0,0,ep))
            q=Q.pack(OID,OID+1,ep,dom,0,7,1)
            rc,new=check(fn,q,s)
            if ep>=MAX-2:
                assert (rc,new)==(2,s)
                continue
            assert rc==0 and BASE["check"](hold,new)==(0,int(dom==41),int(dom==42),0,0)
            ledger=Lease(borrow,new[40:80])
            t0=ledger.check(OP.pack(0,OID+1,0)); t1=ledger.check(OP.pack(0,OID+1,1))
            assert t0[1]==t1[1]==0 and (t0[3],t1[3])==(MAX-1,MAX)
            start=80+32*(dom-41)
            cleared=close_check(close,CLOSE.pack(0,8),new[start:start+32])
            assert cleared==ROW.pack(9,0,0,0)
            assert ledger.check(OP.pack(2,OID+1,0))[4]==0
            assert ledger.check(OP.pack(1,OID+1,MAX-1))[4]==0
            assert ledger.check(OP.pack(1,OID+1,MAX))[4]==1
            final=new[:40]+ledger.state+new[80:start]+cleared+new[start+32:]
            assert BASE["check"](hold,final)==(0,0,0,0,1)
            assert check(fn,Q.pack(OID+1,OID+2,MAX,dom,0,9,1),final)==(2,final)
    return 8


def main():
    compiler,out=(Path(x).resolve() for x in sys.argv[1:])
    out.mkdir(parents=True)
    assert sha(compiler)=="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    subjects=dict(reissue="vfs_fd_cross_table_reissue",close="vfs_fd_final_close",borrow="vfs_fd_two_borrow",hold="vfs_fd_cross_table_hold")
    objs={k:build(compiler,ROOT/"src"/(v+".hepta"),out/(k+".so")) for k,v in subjects.items()}
    fn=bind(out/"reissue.so")
    calls,accepted=campaign(fn)
    composition=composed(fn,bind(out/"borrow.so"),bind(out/"close.so"),bind(out/"hold.so"))
    boundary=terminal_boundary(fn,bind(out/"borrow.so"),bind(out/"close.so"),bind(out/"hold.so"))
    epoch_cases=epoch_boundary(fn,bind(out/"borrow.so"),bind(out/"close.so"),bind(out/"hold.so"))
    chain_calls,chain_linux=chains(fn,bind(out/"borrow.so"),bind(out/"close.so"),bind(out/"hold.so"))
    vacant=(7,0,0,0);live=(9,OID,1,0);collision=(9,OID+1,1,0)
    q=Q.pack(OID,OID+1,7,41,0,7,1)
    clear=state([vacant],[vacant])
    mutants=(
        ("old-alias","compare.ne(iobj,io)","compare.eq(iobj,iobj)",q,state([vacant],[live])),
        ("new-collision","compare.ne(iobj,inew)","compare.eq(iobj,iobj)",q,state([vacant],[collision])),
        ("second-lease","compare.eq(hv8,hz)","compare.eq(hv8,hv8)",q,state([vacant],[vacant],(OID,0,0,7,7))),
        ("epoch","compare.eq(dv2,epoch)","compare.eq(dv2,dv2)",Q.pack(OID,OID+1,6,41,0,7,1),clear),
        ("slot-generation","compare.eq(actualgen,tg)","compare.eq(actualgen,actualgen)",Q.pack(OID,OID+1,7,41,0,6,1),clear),
        ("epoch-overflow","compare.lt(hv9,hmax)","compare.eq(hv9,hv9)",Q.pack(OID,OID+1,MAX,41,0,7,1),state([vacant],[vacant],(OID,0,0,0,MAX))),
        ("epoch-borrow-headroom",'hmax:u64 = const() {"value":18446744073709551613}','hmax:u64 = const() {"value":18446744073709551615}',Q.pack(OID,OID+1,MAX-2,41,0,7,1),state([vacant],[vacant],(OID,0,0,0,MAX-2))),
        ("slot-close-headroom",'dlast:u64 = const() {"value":18446744073709551614}','dlast:u64 = const() {"value":18446744073709551615}',Q.pack(OID,OID+1,7,41,0,MAX-1,1),state([(MAX-1,0,0,0)],[vacant])),
        ("skip-epoch","int.add.wrap(oldep,cone)","int.add.wrap(oldep,oldep)",q,clear),
    )
    src=(ROOT/"src/vfs_fd_cross_table_reissue.hepta").read_text()
    for name,old,new,request,s in mutants:
        assert src.count(old)==1
        alt=out/(name+".hepta");alt.write_text(src.replace(old,new))
        objs[name]=build(compiler,alt,out/(name+".so"))
        try: check(bind(out/(name+".so")),request,s)
        except AssertionError as e: assert e.args[0][0]=="native"
        else: raise AssertionError("undetected "+name)
    receipt=dict(guarded_campaign_calls=calls,successful_random_reissues=accepted,composed_attempts=composition,
                 actual_linux_descriptor_number_reuses=24,actual_linux_alias_closes=48,
                 native_close_receipts=72,stale_new_slot_close_refusals=24,controls=len(mutants),objects=objs,
                 terminal_boundary_attempts=boundary,epoch_boundary_attempts=epoch_cases,carried_chains=8,carried_generation_transitions=256,
                 carried_reissue_attempts=chain_calls,carried_linux_descriptor_number_reuses=chain_linux,
                 serialized_only=True,global_reclamation=False)
    (out/"report.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in receipt.items() if k!="objects"},sort_keys=True))

if __name__=="__main__":main()
