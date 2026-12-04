#!/usr/bin/env python3
"""Native software delivery frontier, independent of reserved TCP cursor."""
import argparse,json,pathlib,random,runpy,struct,tempfile
b=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_egress_take.py"))
build,sha,COMPILER,BAD,invoke,guard,req,state,put,meta,request,MAX,S,D,N,pair=(b[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","req","state","put","meta","request","MAX","S","D","N","pair"))
src=pathlib.Path(__file__).resolve().parents[1]/"src"
M=1<<32
def u(x,i):return struct.unpack_from("!I",x,i)[0]
def w(x):return struct.pack("!I",x%M)
def oracle(ticket,st,q):
    bad=(BAD,st,q)
    if not 73<=len(st)<=65648 or len(q)!=2*N:return bad
    old=b["take_oracle"](ticket,st[:69]+st[73:],q)
    if old[0]==BAD:return bad
    p,e=u(q,0),u(q,N); una,nxt,front=u(st,36),u(st,40),u(st,69)
    span=(nxt-una)%M
    if span>=M//2 or (front-una)%M>span or u(q,N+48)!=front:return bad
    end=(front+e-60)%M
    if p:
        if u(q,48)!=end:return bad
        end=(end+p-60)%M
    if end!=nxt:return bad
    return old[0],old[1][:69]+w(front+e-60)+old[1][69:],old[2]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    s=(src/"ipv6_tcp_egress_frontier.hepta").read_bytes()
    stats={"accepted":0,"refused":0};probes=0
    rng=random.Random(202612020419)
    with tempfile.TemporaryDirectory() as scratch:
        t=pathlib.Path(scratch);f,obj,txt=build(t,c,s,"frontier")
        reserved,_,_=build(t,c,(src/"ipv6_tcp_send_egress_reserved.hepta").read_bytes(),"producer")
        parent,_,_=build(t,c,(src/"ipv6_tcp_egress_take.hepta").read_bytes(),"parent")
        serializer,_,_=build(t,c,(src/"ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def wire(seq,p):
            r=invoke(serializer,req(S,D,seq,seq,len(p),len(p),p),b"!"*(60+len(p)),struct.pack("!III",7,8,0)+b"?"*8)
            assert r[0]==60+len(p);return r[1]
        def produce(seq,p,g=4,second=None,una=None):
            raw=wire(seq,p);una=seq if una is None else una
            st=meta(state(una,seq,1073725440,65515),g,g,0)
            a=invoke(reserved,raw,st,pair());assert a[0]==len(raw)
            z=invoke(reserved,raw,request(a[1],g+1,2),a[2]);assert z[0]==len(raw)
            if second is not None:
                raw2=wire((seq+len(p))%M,second)
                z=invoke(reserved,raw2,request(z[1],g+2,0),z[2]);assert z[0]==len(raw2)
            st=request(z[1],struct.unpack_from("!Q",z[1],52)[0],3)
            return st+w(seq)+b"?"*min(len(raw)+2,65575),z[2],raw
        def check(st,q,ticket=None):
            ticket=st[60:69] if ticket is None else ticket
            got=invoke(f,ticket,st,q);want=oracle(ticket,st,q)
            assert got==want,(st[:73].hex(),len(st),got[0],want[0])
            stats["refused" if got[0]==BAD else "accepted"]+=1
            return got
        st,q,raw=produce(0xfffffffe,b"abcde",second=b"xyz",una=0xfffffffa)
        z=check(st,q);assert z[0]==65 and u(z[1],69)==3 and z[1][73:]==raw+b"??"
        assert z[2][:N]==q[:N] and u(z[1],40)==6
        # Continue actual native transfer of the pending slot and subsequent consumption.
        raw2=wire(3,b"xyz");g=struct.unpack_from("!Q",z[1],52)[0]
        second=invoke(reserved,raw2,request(z[1][:69],g,2),z[2]);assert second[0]==63
        st2=request(second[1],g+1,3)+z[1][69:73]+b"?"*65
        z2=check(st2,second[2]);assert z2[0]==63 and u(z2[1],69)==6 and u(z2[2],N)==0
        corrupt=put(q,N+48,w(9))
        # Actual parent accepts altered sequence because its contract trusts the queue.
        assert invoke(parent,st[60:69],st[:69]+st[73:],corrupt)[0]==65
        assert check(st,corrupt)[0]==BAD
        cases=[(st,q),(put(st,69,w(0xffffffff)),q),(put(st,40,w(7)),q),(put(st,36,w(7)),q),
               (put(st,36,w(6-(1<<31))),q),(st,corrupt),(st,put(q,48,w(4))),
               (st,put(q,0,w(62))),(st,put(q,N,w(64))),(st,put(q,0,w(1))),
               (st,put(q,N,w(65576))),(st[:-3],q),(st[:72],q),(st,q[:-1])]
        for x,y in cases:
            got=check(x,y)
            for right in (False,True):guard(f,x[60:69],x,y,got,right);probes+=1
        for _ in range(160):
            seq=rng.randrange(M);p=rng.randbytes(rng.randrange(1,200));p2=rng.randbytes(rng.randrange(1,100)) if rng.randrange(2) else None
            g=rng.choice([0,0xffffffff,MAX-5 if p2 else MAX-3,rng.randrange(MAX-5)])
            x,y,_=produce(seq,p,g,p2,(seq-rng.randrange(100))%M)
            if rng.randrange(4)==0:x=put(x,69,w(seq+1))
            if rng.randrange(5)==0:y=put(y,N+48,w(seq+2))
            if rng.randrange(6)==0:x=put(x,40,w(u(x,40)+1))
            check(x,y)
        x,y,r=produce(0,b"x"*65515)
        got=check(x,y);assert got[0]==65575 and got[1][73:73+65575]==r
        for right in (False,True):guard(f,x[60:69],x,y,got,right);probes+=1
        mutations=[
            (b"compare.eq(seq,front)",b"compare.eq(seq,seq)",st,corrupt),
            (b"compare.eq(pseq,pe)",b"compare.eq(pseq,pseq)",st,put(q,48,w(4))),
            (b"compare.eq(fnxt,fend)",b"compare.eq(fnxt,fnxt)",put(st,40,w(7)),q),
            (b"compare.lt(span,half)",b"compare.lt(sent,half)",put(st,36,w(6-(1<<31))),q),
            (b"compare.le(sent,span)",b"compare.le(span,span)",put(st,36,w(0xffffffff)),q),
            (b"call(rs,rfrontat,rnewfront)",b"call(rs,rfrontat,rfront)",st,q),
        ]
        for i,(old,new,x,y) in enumerate(mutations):
            assert s.count(old)==1,(i,old)
            m,_,_=build(t,c,s.replace(old,new,1),"mutant"+str(i))
            assert invoke(m,x[60:69],x,y)!=oracle(x[60:69],x,y),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(s),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":probes,"mutants_rejected":len(mutations),"actual_two_packet_frontier":True,"parent_sequence_trust_reproduced":True,"ack_authority":False,"actual_nic_tx":False,"concurrent_transaction":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
