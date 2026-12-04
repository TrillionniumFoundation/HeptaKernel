#!/usr/bin/env python3
"""Exclusive generation-bound native send staging/cancellation; not driver authority."""
import argparse,json,pathlib,random,runpy,struct,tempfile
cancel=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_send_cancel.py"))
enqueue=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_send_enqueue.py"))
build,sha,COMPILER,BAD,invoke,guard,req,state,slot,put=(cancel[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","req","state","slot","put"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_send_generation.hepta"
MAX=(1<<64)-1
S,D=cancel["S"],cancel["D"]
def meta(s,g,e,op):
    return s+struct.pack("!QQB",g,e,op)
def request(s,g,op):
    return put(s,60,struct.pack("!QB",g,op))
def oracle(w,s,q):
    bad=(BAD,s,q)
    if len(s)!=69:return bad
    g,e,op=struct.unpack_from("!QQB",s,52)
    if g!=e or g==MAX or op>1 or (op==0 and g==MAX-1):return bad
    r,ss,qq=(enqueue if op==0 else cancel)["oracle"](w,s[:52],q)
    if r==BAD:return bad
    return r,ss+struct.pack("!Q",g+1)+s[60:],qq
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=SOURCE.read_bytes()
    parent=SOURCE.with_name("ipv6_tcp_send_cancel.hepta").read_bytes().split(b"\n",1)[1]
    parent=parent.replace(b'v1_s52:usize = const() {"value":52}',b'v1_s52:usize = const() {"value":69}').replace(b"fn ipv6_tcp_send_cancel(",b"fn gen_cancel(",1).replace(b"fn ipv6_tcp_send_enqueue(",b"fn gen_enqueue(",1)
    assert source.endswith(parent)
    rng=random.Random(202612020024);stats={"accepted":0,"refused":0}
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,c,source,"generation")
        serializer,_,_=build(tmp,c,SOURCE.with_name("ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def wire(seq,p):
            r=struct.pack("!III",7,8,0)+b"?"*8
            out=invoke(serializer,req(S,D,seq,seq,len(p),len(p),p),b"!"*(60+len(p)),r)
            assert out[0]==60+len(p);return out[1]
        def check(w,s,q):
            want=oracle(w,s,q);got=invoke(f,w,s,q)
            assert got==want,(len(w),s.hex(),len(q),got[0],want[0])
            stats["refused" if want[0]==BAD else "accepted"]+=1
            return got
        w=wire(0xfffffffe,b"abcde")
        initial=state(0xfffffffa,0xfffffffe,9,5);empty=slot(len(w)+8)
        for g in (0,1,0xfffffffe,0xffffffff,1<<32,(1<<63)-1,MAX-2):
            a=check(w,meta(initial,g,g,0),empty);assert a[0]==65
            b=check(w,request(a[1],g+1,1),a[2]);assert b[0]==65 and b[1][:52]==initial
            assert check(w,request(b[1],g+1,1),b[2])[0]==BAD
            if g<MAX-3:
                cc=check(w,request(b[1],g+2,0),b[2]);assert cc[0]==65
                assert cc[1][:52]==a[1][:52] and cc[2]==a[2]
                assert check(w,request(cc[1],g+1,1),cc[2])[0]==BAD
                assert check(w,request(cc[1],g+3,1),cc[2])[0]==65
        # Reserve cancellation capacity even at the final two generations.
        assert check(w,meta(initial,MAX-1,MAX-1,0),empty)[0]==BAD
        assert check(w,meta(initial,MAX,MAX,0),empty)[0]==BAD
        a=check(w,meta(initial,MAX-2,MAX-2,0),empty)
        b=check(w,request(a[1],MAX-1,1),a[2]);assert b[0]==65
        assert check(w,request(b[1],MAX,0),b[2])[0]==BAD
        for _ in range(600):
            n=rng.randrange(1,100);seq=rng.randrange(1<<32);g=rng.choice([0,0xffffffff,MAX-1,MAX,rng.randrange(1<<64)])
            ww=wire(seq,rng.randbytes(n));ss=state(seq,seq,n,n);qq=slot(len(ww)+rng.randrange(8))
            e=rng.choice([g,g,(g+1)&MAX,g^1,g^(1<<32)])
            check(ww,meta(ss,g,e,0),qq)
            good=check(ww,meta(ss,3,3,0),qq)
            check(ww,request(good[1],rng.choice([4,4,3,5,4^(1<<32)]),rng.choice([0,1,1,2,255])),good[2])
        normal=meta(initial,4,4,0)
        cases=[(w,normal,empty),(w,normal[:-1],empty),(w,normal+b"X",empty),(w,meta(initial,4,5,0),empty),
               (w,meta(initial,4,4^(1<<32),0),empty),(w,meta(initial,MAX-1,MAX-1,0),empty),
               (w,meta(initial,MAX,MAX,0),empty),(w,meta(initial,4,4,2),empty),(w,normal,empty[:len(w)+3]),
               (w[:-1],normal,empty),(w,meta(state(0xfffffffa,0xfffffffe,8,5),4,4,0),empty)]
        staged=check(w,normal,empty)
        cases += [(w,request(staged[1],5,1),staged[2]),(w,request(staged[1],4,1),staged[2]),
                  (w,request(staged[1],5,1),put(staged[2],4+len(w)-1,b"z"))]
        for p,s,q in cases:
            want=check(p,s,q)
            for right in (False,True):guard(f,p,s,q,want,right)
        maxw=wire(0,b"x"*65515)
        assert check(maxw,meta(state(0,0,65515,65515),7,7,0),slot(len(maxw)))[0]==65575
        prefix,tail=source.split(b"fn gen_cancel(",1)
        mutants=[
          (b"compare.eq(hi,ehi)",b"compare.eq(hi,hi)",w,meta(initial,4,4^(1<<32),0),empty),
          (b"compare.eq(lo,elo)",b"compare.eq(lo,lo)",w,meta(initial,4,5,0),empty),
          (b"bool.and(same,available)",b"bool.and(same,same)",w,meta(staged[1][:52],MAX,MAX,1),staged[2]),
          (b"bool.and(allowed,stageavailable)",b"bool.and(allowed,allowed)",w,meta(initial,MAX-1,MAX-1,0),empty),
          (b"compare.le(op,one)",b"compare.le(op,op)",w,request(staged[1],5,2),staged[2]),
          (b"int.add.wrap(ul,uone)",b"int.add.wrap(ul,uzero)",w,normal,empty),
          (b"int.add.wrap(hh,hone)",b"int.add.wrap(hh,hl)",w,meta(initial,0xffffffff,0xffffffff,0),empty),
          (b"call(ps,p56,pl)",b"call(ps,p56,ph)",w,normal,empty),
          (b'{"function":"gen_enqueue"}',b'{"function":"gen_cancel"}',w,normal,empty),
          (b"compare.ne(rc,rbad)",b"compare.eq(rc,rbad)",w,normal,empty)]
        for i,(old,new,p,s,q) in enumerate(mutants):
            assert prefix.count(old)==1,(i,old)
            mp=prefix.replace(old,new)
            if b"uzero" in new:mp=mp.replace(b"  unext:u32",b'  uzero:u32 = const() {"value":0}\n  unext:u32')
            g,_,_=build(tmp,c,mp+b"fn gen_cancel("+tail,"mutant"+str(i))
            assert invoke(g,p,s,q)!=oracle(p,s,q),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":2*len(cases),"mutants_rejected":len(mutants),"same_bytes_cross_generation_replay_refused":True,"nonwrapping_generation":True,"terminal_cancel_capacity_reserved":True,"native_stage_and_cancel":True,"actual_nic_tx":False,"concurrent_transaction":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
