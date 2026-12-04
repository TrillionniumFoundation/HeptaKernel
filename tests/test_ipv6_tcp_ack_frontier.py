#!/usr/bin/env python3
"""Pure ACK update bounded by delivered software bytes, not reservations."""
import argparse,json,pathlib,random,runpy,struct,tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_apply.py"))
b=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_egress_frontier.py"))
build,sha,COMPILER,BAD,packet,invoke,guard=(a[k] for k in ("build","sha","COMPILER","BAD","packet","invoke","guard"))
M=1<<32
S=pathlib.Path(__file__).resolve().parents[1]/"src"
def w(n):return struct.pack("!I",n%M)
def u(s,i):return struct.unpack_from("!I",s,i)[0]
def put(s,i,v):return s[:i]+v+s[i+len(v):]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=(S/"ipv6_tcp_ack_frontier.hepta").read_bytes()
    oldsrc=(S/"ipv6_tcp_ack_apply.hepta").read_bytes()
    assert source.split(b"fn ipv6_tcp_window_input(",1)[1]==oldsrc.split(b"fn ipv6_tcp_window_input(",1)[1]
    rng=random.Random(202612020625);counts={"advance":0,"duplicate":0,"refused":0}
    recv=w(9)+w(8)
    def state(una,nxt,front,n=73):
        x=bytes((i*71+13)%256 for i in range(n))
        return put(put(put(x,36,w(una)),40,w(nxt)),69,w(front))[:n]
    def want(st,ack,valid=True,header=60):
        if not 73<=len(st)<=65648:return BAD,st
        una,nxt,front=(u(st,i) for i in (36,40,69))
        span=(nxt-una)%M; delivered=(front-una)%M; delta=(ack-una)%M
        if not valid or span>=M//2 or delivered>span or delta>delivered:return BAD,st
        return header,put(st,36,w(ack))
    with tempfile.TemporaryDirectory() as tmp:
        t=pathlib.Path(tmp);f,obj,txt=build(t,c,source,"frontier_ack")
        old,_,_=build(t,c,oldsrc,"old_ack")
        def check(st,ack,valid=True,flags=16,n=0,seq=9,opts=b"",r=recv,raw=None):
            raw=packet(rng,seq,ack%M,flags,n,opts) if raw is None else raw
            expected=want(st,ack,valid,60+len(opts))
            got=invoke(f,raw,st,r);assert got==expected,(got[0],expected[0],st[:73].hex(),ack)
            counts["refused" if got[0]==BAD else "duplicate" if got[1]==st else "advance"]+=1
            return raw,expected
        for una in (0,1,0x7fffffff,0x80000000,0xfffffffe,0xffffffff):
            for span in range(9):
                for delivered in range(11):
                    for off in range(-2,12):
                        check(state(una,una+span,una+delivered),(una+off)%M)
        for _ in range(1200):
            una=rng.randrange(M);span=rng.choice([0,1,M//2-1,M//2,M//2+1,rng.randrange(M)])
            delivered=rng.choice([0,1,span,span+1,rng.randrange(M)])
            off=rng.choice([-1,0,1,delivered,delivered+1,span,rng.randrange(M)])
            check(state(una,una+span,una+delivered),(una+off)%M)
        st=state(0xfffffffe,6,3)
        raw=packet(rng,9,6,16)
        assert invoke(old,raw,st[36:44],recv)[0]==60
        assert check(st,6,raw=raw)[1]==(BAD,st)
        cases=[]
        for ack in (0xfffffffd,0xfffffffe,0,3,4,6):
            raw,expected=check(st,ack);cases.append((raw,st,recv,expected))
        for flags,n,seq,opts in ((17,0,9,b""),(16,1,9,b""),(16,0,19,b""),(16,0,9,b"\x01"*4)):
            raw,expected=check(st,3,flags==16 and n==0 and seq==9,flags,n,seq,opts);cases.append((raw,st,recv,expected))
        raw=bytearray(packet(rng,9,3,16));raw[56]^=1
        raw,expected=check(st,3,False,raw=bytes(raw));cases.append((raw,st,recv,expected))
        for x in (st[:72],st[:36],b"",st+b"x"):
            raw,expected=check(x,3);cases.append((raw,x,recv,expected))
        raw=packet(rng,9,3,16);cases.append((raw,st,recv[:7],(BAD,st)))
        for raw,x,r,expected in cases:
            for right in (False,True):guard(f,raw,x,r,expected,right)
        for n in (73,74,65647,65648,65649):
            check(state(0,3,2,n),2)
        # Actual native producer and frontier consumer, with wrap and queued second packet.
        reserved,_,_=build(t,c,(S/"ipv6_tcp_send_egress_reserved.hepta").read_bytes(),"producer")
        frontier,_,_=build(t,c,(S/"ipv6_tcp_egress_frontier.hepta").read_bytes(),"consumer")
        serializer,_,_=build(t,c,(S/"ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def wire(seq,p):
            x=b["invoke"](serializer,b["req"](b["S"],b["D"],seq,seq,len(p),len(p),p),b"!"*(60+len(p)),struct.pack("!III",7,8,0)+b"?"*8)
            assert x[0]==60+len(p);return x[1]
        p1=wire(0xfffffffe,b"abcde");p2=wire(3,b"xyz")
        s=b["meta"](b["state"](0xfffffffe,0xfffffffe,1073725440,65515),4,4,0)
        x=b["invoke"](reserved,p1,s,b["pair"]());assert x[0]==65
        x=b["invoke"](reserved,p1,b["request"](x[1],5,2),x[2]);assert x[0]==65
        x=b["invoke"](reserved,p2,b["request"](x[1],6,0),x[2]);assert x[0]==63
        s=b["request"](x[1],7,3)+w(0xfffffffe)+b"?"*65
        q=x[2]
        assert check(s,3)[1]==(BAD,s)
        z=b["invoke"](frontier,s[60:69],s,q);assert z[0]==65 and u(z[1],69)==3
        assert check(z[1],6)[1]==(BAD,z[1])
        raw,expected=check(z[1],3);s=invoke(f,raw,z[1],recv)[1];assert s==expected[1] and u(s,36)==3
        assert check(s,0xfffffffe)[1]==(BAD,s)
        assert check(s,3)[1]==(60,s)
        x=b["invoke"](reserved,p2,b["request"](s[:69],8,2),z[2]);assert x[0]==63
        s=b["request"](x[1],9,3)+s[69:73]+b"?"*65
        z=b["invoke"](frontier,s[60:69],s,x[2]);assert z[0]==63 and u(z[1],69)==6
        raw,expected=check(z[1],6);s=invoke(f,raw,z[1],recv)[1];assert u(s,36)==6
        mutations=[
            (b"compare.le(delta,delivered)",b"compare.le(delta,span)",st,6),
            (b"compare.le(delivered,span)",b"compare.le(delivered,delivered)",state(0,2,3),1),
            (b"compare.lt(span,half)",b"compare.lt(delivered,half)",state(0,M//2,1),1),
            (b"compare.eq(su,sa)",b"compare.eq(su,su)",st,3),
            (b'i0:usize = const() {"value":36}',b'i0:usize = const() {"value":35}',st,3),
        ]
        for i,(before,after,x,ack) in enumerate(mutations):
            assert source.count(before)==1
            g,_,_=build(t,c,source.replace(before,after),"mutant"+str(i))
            raw=packet(rng,9,ack,16);expected=want(x,ack)
            assert invoke(f,raw,x,recv)==expected and invoke(g,raw,x,recv)!=expected
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,
            "stats":counts,"guard_probes":2*len(cases),"mutants_rejected":len(mutations),
            "parent_reserved_ack_reproduced":True,"actual_two_packet_ack_frontier":True,
            "actual_nic_tx":False,"ack_authority":False,"concurrent_transaction":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
