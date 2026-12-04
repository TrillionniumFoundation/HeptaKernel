#!/usr/bin/env python3
"""Native bounded software egress consumption with nonwrapping terminal capacity."""
import argparse,json,pathlib,random,runpy,struct,tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_send_egress.py"))
build,sha,COMPILER,BAD,invoke,guard,req,state,put,meta,request,MAX,S,D,N,pair=(base[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","req","state","put","meta","request","MAX","S","D","N","pair"))
SRC=pathlib.Path(__file__).resolve().parents[1]/"src"
def lengths(q):
    return struct.unpack_from("!I",q,0)[0],struct.unpack_from("!I",q,N)[0]
def shape(n):return n==0 or 61<=n<=65575
def reserved_oracle(w,s,q):
    bad=(BAD,s,q)
    if len(s)!=69 or len(q)!=2*N:return bad
    p,e=lengths(q)
    if not(shape(p) and shape(e)):return bad
    g,_,op=struct.unpack_from("!QQB",s,52)
    need=(1 if op==1 else 2)+(e!=0)
    if MAX-g<need:return bad
    return base["oracle"](w,s,q)
def take_oracle(ticket,st,q):
    bad=(BAD,st,q)
    if len(ticket)!=9 or not 69<=len(st)<=69+65575 or len(q)!=2*N:return bad
    s=st[:69];o=st[69:];g,e,op=struct.unpack_from("!QQB",s,52)
    p,n=lengths(q)
    if g!=e or ticket!=s[60:] or op!=3 or g==MAX:return bad
    if not shape(p) or not 61<=n<=65575 or n>len(o) or MAX-g<1+(p!=0):return bad
    return n,put(s,52,struct.pack("!Q",g+1))+q[N+4:N+4+n]+o[n:],put(q,N,bytes(4))
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    rs=(SRC/"ipv6_tcp_send_egress_reserved.hepta").read_bytes()
    ts=(SRC/"ipv6_tcp_egress_take.hepta").read_bytes()
    parent=(SRC/"ipv6_tcp_send_egress.hepta").read_bytes()
    original=rs.split(b"fn egress_capacity(",1)[0].replace(b"fn ipv6_tcp_send_egress_reserved(",b"fn ipv6_tcp_send_egress(",1)
    original=original.replace(b'  basegood:bool = bool.and(valid,permitted)\n  capacity:bool = call(tq,hi,lo,op) {"function":"egress_capacity"}\n  good:bool = bool.and(basegood,capacity)\n',b'  good:bool = bool.and(valid,permitted)\n',1)
    assert original==parent
    rng=random.Random(202612020225);stats={"stage":0,"cancel":0,"transfer":0,"take":0,"refused":0};probes=0
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);reserved,robj,rtxt=build(tmp,c,rs,"reserved")
        take,tobj,ttxt=build(tmp,c,ts,"take")
        old_egress,_,_=build(tmp,c,parent,"parent-egress")
        serializer,_,_=build(tmp,c,(SRC/"ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def wire(seq,p):
            r=struct.pack("!III",7,8,0)+b"?"*8
            result=invoke(serializer,req(S,D,seq,seq,len(p),len(p),p),b"!"*(60+len(p)),r)
            assert result[0]==60+len(p);return result[1]
        def check(w,s,q):
            want=reserved_oracle(w,s,q);got=invoke(reserved,w,s,q)
            assert got==want,(len(w),s.hex(),len(q),got[0],want[0])
            stats["refused" if want[0]==BAD else ("stage","cancel","transfer")[s[68]]]+=1
            return got
        def consume(ticket,st,q):
            want=take_oracle(ticket,st,q);got=invoke(take,ticket,st,q)
            assert got==want,(ticket.hex(),st[:69].hex(),len(st),len(q),got[0],want[0])
            stats["refused" if want[0]==BAD else "take"]+=1
            return got
        def drain(s,q,capacity):
            g=struct.unpack_from("!Q",s,52)[0];s=request(s,g,3)
            return consume(s[60:],s+b"?"*capacity,q)
        w=wire(0xfffffffe,b"abcde");w2=wire(3,b"z");empty=pair()
        initial=state(0xfffffffa,0xfffffffe,12,5)
        for g in (0,1,0xfffffffe,0xffffffff,1<<32,MAX-5,MAX-4,MAX-3):
            a=check(w,meta(initial,g,g,0),empty);assert a[0]==65
            b=check(w,request(a[1],g+1,2),a[2]);assert b[0]==65
            out=drain(b[1],b[2],67);assert out[0]==65 and out[1][69:]==w+b"??"
            assert out[1][:52]==b[1][:52] and out[2]==put(b[2],N,bytes(4))
            assert drain(out[1][:69],out[2],65)[0]==BAD
            stale=request(out[1][:69],g+2,3)
            assert consume(stale[60:],stale+b"?"*65,b[2])[0]==BAD
            if g<=MAX-5:
                c2=check(w2,request(b[1],g+2,0),b[2]);assert c2[0]==61
                out2=drain(c2[1],c2[2],65);assert out2[0]==65
                assert out2[2][:N]==c2[2][:N] and out2[1][:52]==c2[1][:52]
                done=check(w2,request(out2[1][:69],g+4,1),out2[2]);assert done[0]==61
                c3=check(w2,request(c2[1],g+3,1),c2[2]);assert c3[0]==61
                assert drain(c3[1],c3[2],65)[0]==65
            else:
                assert check(w2,request(b[1],g+2,0),b[2])[0]==BAD
        # Exact exhaustion defect in #407: transfer at final generation stranded a busy slot.
        a=check(w,meta(initial,MAX-2,MAX-2,0),empty);assert a[0]==65
        blocked=request(a[1],MAX-1,2)
        old=invoke(old_egress,w,blocked,a[2])
        assert old==base["oracle"](w,blocked,a[2]) and old[0]==65
        assert struct.unpack_from("!Q",old[1],52)[0]==MAX and lengths(old[2])==(0,65)
        assert drain(old[1],old[2],65)[0]==BAD and check(w,blocked,a[2])[0]==BAD
        assert check(w,request(a[1],MAX-1,1),a[2])[0]==65
        assert check(w,meta(initial,MAX-1,MAX-1,0),empty)[0]==BAD
        # Actual staged and transferred packet for independent refusal and mutation tests.
        a=check(w,meta(initial,4,4,0),empty);b=check(w,request(a[1],5,2),a[2])
        st=request(b[1],6,3)+b"?"*67;ticket=st[60:69];q=b[2]
        corrupt_pending=put(q,0,struct.pack("!I",65576))
        busy=check(w2,request(b[1],6,0),q)
        both=request(busy[1],7,3)+b"?"*67
        lastboth=put(both,52,struct.pack("!QQ",MAX-1,MAX-1))
        lastone=put(st,52,struct.pack("!QQ",MAX-1,MAX-1))
        cases=[(ticket,st,q),(ticket,st[:-3],q),(ticket,st[:69]+b"?"*65576,q),
               (ticket,st[:68],q),(ticket,st,q[:-1]),(ticket,st,q+b"x"),
               (ticket[:-1],st,q),(ticket+b"x",st,q),(put(ticket,0,b"\x01"),st,q),
               (ticket,st,put(q,N,bytes(4))),(ticket,st,put(q,N,struct.pack("!I",60))),
               (ticket,st,put(q,N,struct.pack("!I",65576))),(ticket,st,corrupt_pending),
               (both[60:69],both,busy[2]),(lastboth[60:69],lastboth,busy[2]),
               (lastone[60:69],lastone,q),(ticket,put(st,60,struct.pack("!Q",5)),q),
               (ticket,put(st,68,b"\x02"),q)]
        for t,s,qq in cases:
            got=consume(t,s,qq)
            for right in (False,True):guard(take,t,s,qq,got,right);probes+=1
        maxw=wire(0,b"x"*65515);m=check(maxw,meta(state(0,0,65515,65515),7,7,0),empty)
        mm=check(maxw,request(m[1],8,2),m[2]);mst=request(mm[1],9,3)+b"?"*65575
        mout=consume(mst[60:69],mst,mm[2]);assert mout[0]==65575 and mout[1][69:]==maxw
        for right in (False,True):guard(take,mst[60:69],mst,mm[2],mout,right);probes+=1
        for i in range(150):
            n=rng.randrange(1,256);seq=rng.randrange(1<<32);g=rng.choice([0,0xffffffff,MAX-3,MAX-4,rng.randrange(MAX-3)])
            ww=wire(seq,rng.randbytes(n));aa=check(ww,meta(state(seq,seq,n,n),g,g,0),empty)
            bb=check(ww,request(aa[1],g+1,2),aa[2]);assert bb[0]==len(ww)
            s2=request(bb[1],g+2,3)+b"?"*(len(ww)+rng.choice([-1,0,1,2]))
            t2=s2[60:69];q2=bb[2]
            if rng.randrange(4)==0:t2=put(t2,0,bytes([t2[0]^1]))
            if rng.randrange(5)==0:q2=put(q2,N,struct.pack("!I",rng.choice([0,60,65576])))
            consume(t2,s2,q2)
        # Independent compiled controls. Every mutation isolates a policy/store, and the oracle stays unchanged.
        rm=[
            (b"bool.and(basegood,capacity)",b"bool.and(basegood,basegood)",w,blocked,base["oracle"](w,meta(initial,MAX-2,MAX-2,0),empty)[2]),
            (b'{"value":4294967292}',b'{"value":4294967293}',w2,request(b[1],6,0),q),
            (b"bool.and(firstok,secondok)",b"bool.and(firstok,firstok)",w2,request(b[1],6,0),put(q,N,struct.pack("!I",65576))),
        ]
        # Second control specifically needs a live occupied slot and only two generations left.
        rm[1]=(rm[1][0],rm[1][1],w2,put(request(b[1],MAX-2,0),52,struct.pack("!Q",MAX-2)),q)
        for i,(old,new,raw,s,qq) in enumerate(rm):
            assert rs.count(old)==1,(i,old)
            f,_,_=build(tmp,c,rs.replace(old,new,1),"reserve-mutant"+str(i))
            assert invoke(f,raw,s,qq)!=reserved_oracle(raw,s,qq),("reserve mutant",i)
        tm=[
            (b"compare.eq(jexpected,jactual)",b"compare.eq(jexpected,jexpected)",put(ticket,0,b"\x01"),st,q),
            (b"bool.and(pvalid,validpair)",b"bool.and(validpair,validpair)",ticket,st,corrupt_pending),
            (b"bool.not(qblocked)",b"bool.not(qlast)",lastone[60:69],lastone,q),
            (b"bool.and(qlast,qbusy)",b"bool.and(qlast,qnever)",lastboth[60:69],lastboth,busy[2]),
            (b"buffer.store(bs,bdest,value)",b"buffer.store(bs,bdest,bprefix)",ticket,st,q),
            (b"call(rq,rsecond,rz)",b"call(rq,rsecond,rc)",ticket,st,q),
            (b"call(ps,p56,pl)",b"call(ps,p56,ph)",ticket,st,q),
        ]
        # Type-preserving substitute byte.
        tm[4]=(tm[4][0],b"buffer.store(bs,bdest,wrongbyte)",ticket,st,q)
        for i,(old,new,t,s,qq) in enumerate(tm):
            assert ts.count(old)==1,(i,old)
            mutant=ts.replace(old,new,1)
            if i==3:mutant=mutant.replace(b"  qblocked:bool",b'  qnever:bool = const() {"value":false}\n  qblocked:bool')
            if i==4:mutant=mutant.replace(b"  _ = buffer.store(bs,bdest,wrongbyte)",b'  wrongbyte:u8 = const() {"value":0}\n  _ = buffer.store(bs,bdest,wrongbyte)')
            f,_,_=build(tmp,c,mutant,"take-mutant"+str(i))
            assert invoke(f,t,s,qq)!=take_oracle(t,s,qq),("take mutant",i)
        print(json.dumps({"compiler":COMPILER,"reserved_source_sha":sha(rs),"reserved_object_sha":robj,"reserved_text_sha":rtxt,
            "take_source_sha":sha(ts),"take_object_sha":tobj,"take_text_sha":ttxt,"stats":stats,"guard_probes":probes,
            "mutants_rejected":len(rm)+len(tm),"generation_capacity_reserved":True,"parent_terminal_stranding_reproduced":True,
            "exact_software_consumer_copy":True,"pending_preserved":True,"actual_nic_tx":False,"ack_authority":False,
            "concurrent_transaction":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
