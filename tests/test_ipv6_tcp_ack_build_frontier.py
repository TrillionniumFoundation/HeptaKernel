#!/usr/bin/env python3
"""Native outgoing ACK sequence from the same bounded software send frontier."""
import argparse,json,pathlib,random,runpy,struct,tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_build_tuple.py"))
e=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_egress_frontier.py"))
build,sha,COMPILER,BAD,invoke,guard,checksum,request,w,u,S=(a[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","checksum","request","w","u","S"))
M=1<<32
def oracle(q,o,r):
    if len(q)!=74:return BAD,o,r
    una,nxt,front=(u(q,k) for k in (36,40,69))
    span=(nxt-una)%M
    if span>=M//2 or (front-una)%M>span:return BAD,o,r
    legacy=q[:40]+w(front)+q[73:74]+bytes(3)
    return a["oracle"](legacy,o,r)
def put(x,i,b):return x[:i]+b+x[i+len(b):]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_ack_build_frontier.hepta").read_bytes()
    rng=random.Random(202612021425);stats={"accepted":0,"refused":0};probes=0
    ident=e["S"]+e["D"]+struct.pack("!HH",1234,4321)
    o=b"!"*72
    def state(una,nxt,front,scale=0,identity=ident):
        return identity+w(una)+w(nxt)+bytes(25)+w(front)+bytes([scale])
    r=struct.pack("!III",0xffffffff,5,3)+b"abcdefgh"+ident
    q=state(0xfffffffe,6,3)
    with tempfile.TemporaryDirectory() as td:
        p=pathlib.Path(td);f,obj,txt=build(p,c,src,"frontier_ack")
        old,_,_=build(p,c,(S/"ipv6_tcp_ack_build_tuple.hepta").read_bytes(),"old")
        def check(q,o,r):
            want=oracle(q,o,r);got=invoke(f,q,o,r)
            assert got==want,(got[0],want[0],q.hex(),len(o),len(r))
            stats["refused" if got[0]==BAD else "accepted"]+=1
            if got[0]!=BAD:
                wire=got[1][:60];assert u(wire,44)==u(q,69)
                assert checksum(wire[8:40]+struct.pack("!I3xB",20,6)+wire[40:])==0
            return got
        assert check(q,o,r)[0]==60
        legacy=q[:44]+q[73:74]+bytes(3)
        before=invoke(old,legacy,o,r)
        assert before[0]==60 and u(before[1],44)==6 and u(check(q,o,r)[1],44)==3
        cases=[(q,o,r),(q[:73],o,r),(q+b"X",o,r),(q,o[:59],r),(q,o,r[:47]),
               (put(q,69,w(7)),o,r),(put(q,69,w(0xfffffffd)),o,r),
               (put(q,40,w(0x7ffffffe)),o,r),(put(q,73,b"\x0f"),o,r)]
        for i in range(36):
            badr=put(r,len(r)-36+i,bytes([r[-36+i]^1]))
            cases.append((q,o,badr))
        for qr,oo,rr in cases:
            want=check(qr,oo,rr)
            for right in (False,True):guard(f,qr,oo,rr,want,right);probes+=1
        for una in (0,1,0x7fffffff,0x80000000,0xfffffffe,0xffffffff):
            for span in (0,1,2,7,M//2-1,M//2,M//2+1,M-1):
                for sent in (0,1,span,(span+1)%M,M-1):
                    for scale in (0,1,14,15):
                        check(state(una,(una+span)%M,(una+sent)%M,scale),o,r)
        for _ in range(1000):
            una=rng.randrange(M);span=rng.randrange(M)
            sent=rng.choice([0,span,span//2,(span+1)%M,rng.randrange(M)])
            cap=rng.choice([0,1,8,64,65535]);used=rng.randrange(cap+1)
            rr=struct.pack("!III",rng.randrange(M),cap-used,used)+rng.randbytes(cap)+ident
            check(state(una,(una+span)%M,(una+sent)%M,rng.randrange(16)),o,rr)
        # Real native enqueue/transfer/consume states, preserving the frontier.
        b=e["b"];prod,_,_=build(p,c,(S/"ipv6_tcp_send_egress_reserved.hepta").read_bytes(),"producer")
        take,_,_=build(p,c,(S/"ipv6_tcp_egress_frontier.hepta").read_bytes(),"consumer")
        ser,_,_=build(p,c,(S/"ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def wire(seq,data):
            z=invoke(ser,b["req"](b["S"],b["D"],seq,seq,len(data),len(data),data),b"!"*(60+len(data)),struct.pack("!III",7,8,0)+b"?"*8)
            assert z[0]==60+len(data);return z[1]
        p1=wire(0xfffffffe,b"abcde");p2=wire(3,b"xyz")
        s=b["meta"](b["state"](0xfffffffe,0xfffffffe,1073725440,65515),4,4,0)
        x=invoke(prod,p1,s,b["pair"]());assert x[0]==65
        x=invoke(prod,p1,b["request"](x[1],5,2),x[2]);assert x[0]==65
        x=invoke(prod,p2,b["request"](x[1],6,0),x[2]);assert x[0]==63
        s=b["request"](x[1],7,3)+w(0xfffffffe)+b"?"*65
        rr=struct.pack("!III",7,8,0)+b"!"*8+s[:36]
        pre=check(s[:73]+b"\0",o,rr);assert u(pre[1],44)==0xfffffffe and u(s,40)==6
        z=invoke(take,s[60:69],s,x[2]);assert z[0]==65 and u(z[1],69)==3
        mid=check(z[1][:73]+b"\0",o,rr);assert u(mid[1],44)==3
        x=invoke(prod,p2,b["request"](z[1][:69],8,2),z[2]);assert x[0]==63
        s=b["request"](x[1],9,3)+z[1][69:73]+b"?"*65
        z=invoke(take,s[60:69],s,x[2]);assert z[0]==63 and u(z[1],69)==6
        post=check(z[1][:73]+b"\0",o,rr);assert u(post[1],44)==6
        variants=[
          (b"compare.le(sent,flight)",b"compare.le(sent,sent)",put(q,69,w(7)),r),
          (b"compare.lt(flight,half)",b"compare.le(flight,half)",put(q,40,w(0x7ffffffe)),r),
          (b"prepare(sq,so,front,rcv,free,ss)",b"prepare(sq,so,nxt,rcv,free,ss)",q,r),
          (b"branch matched build_ack(bq,bo,br) refuse()",b"branch matched build_ack(bq,bo,br) build_ack(bq,bo,br)",q,put(r,len(r)-1,bytes([r[-1]^1])))]
        for i,(before,after,qr,rr) in enumerate(variants):
            assert src.count(before)==1
            g,_,_=build(p,c,src.replace(before,after),"mutant"+str(i))
            assert invoke(g,qr,o,rr)!=oracle(qr,o,rr),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":probes,"mutants_rejected":len(variants),"native_outgoing_ack_frontiers":[4294967294,3,6],"actual_nic_tx":False,"concurrent_transaction":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
