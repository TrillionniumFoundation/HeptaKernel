#!/usr/bin/env python3
"""Native reverse-direction connection tuple binding before pure ACK publication."""
import argparse,json,pathlib,random,runpy,struct,tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_frontier.py"))
b=a["b"]
build,sha,COMPILER,BAD,packet,invoke,guard,w,u,put=(a[k] for k in ("build","sha","COMPILER","BAD","packet","invoke","guard","w","u","put"))
resign=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_input.py"))["resign"]
S=a["S"];M=1<<32
def reverse_tuple(raw):
    return raw[24:40]+raw[8:24]+raw[42:44]+raw[40:42]
def bind(raw,st):
    return resign(bytearray(put(put(put(put(raw,8,st[16:32]),24,st[:16]),40,st[34:36]),42,st[32:34])))
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_ack_tuple.hepta").read_bytes()
    parent=(S/"ipv6_tcp_ack_frontier.hepta").read_bytes()
    assert src.split(b"fn ipv6_tcp_window_input(",1)[1]==parent.split(b"fn ipv6_tcp_window_input(",1)[1]
    rng=random.Random(202612020721);recv=w(9)+w(8);stats={"advance":0,"duplicate":0,"refused":0};probes=0
    def state(raw,una,nxt,front,n=73):
        st=reverse_tuple(raw)+w(una)+w(nxt)+w(1024)+w(100)+bytes(17)+w(front)+b"x"*max(0,n-73)
        return st[:n]
    def oracle(raw,st,r=recv,valid=True):
        if not valid or len(raw)<60 or not 73<=len(st)<=65648 or len(r)!=8 or reverse_tuple(raw)!=st[:36]:return BAD,st
        una,nxt,front=(u(st,i) for i in (36,40,69));ack=u(raw,48)
        span=(nxt-una)%M;delivered=(front-una)%M;delta=(ack-una)%M
        if span>=M//2 or delivered>span or delta>delivered:return BAD,st
        return 40+4*(raw[52]>>4),put(st,36,w(ack))
    with tempfile.TemporaryDirectory() as tmp:
        t=pathlib.Path(tmp);f,obj,txt=build(t,c,src,"tuple")
        old,_,_=build(t,c,parent,"parent")
        def check(raw,st,r=recv,valid=True):
            want=oracle(raw,st,r,valid);got=invoke(f,raw,st,r)
            assert got==want,(got[0],want[0],raw[:60].hex(),st[:73].hex())
            stats["refused" if got[0]==BAD else "duplicate" if got[1]==st else "advance"]+=1
            return want
        raw=packet(rng,9,3,16);st=state(raw,0xfffffffe,6,3)
        check(raw,st)
        cases=[(raw,st,recv,True)]
        # Each byte independently changed on the wire, with valid repaired checksum.
        for i in list(range(8,44)):
            wrong=bytearray(raw);wrong[i]^=1;wrong=resign(wrong)
            assert invoke(old,wrong,st,recv)[0]==60
            check(wrong,st);cases.append((wrong,st,recv,True))
        # The stored tuple is independently mutated as well.
        for i in range(36):
            wrong=put(st,i,bytes([st[i]^1]));check(raw,wrong)
        forward=resign(bytearray(put(put(put(put(raw,8,st[:16]),24,st[16:32]),40,st[32:34]),42,st[34:36])))
        assert invoke(old,forward,st,recv)[0]==60;check(forward,st)
        for una in (0,1,0x7fffffff,0x80000000,0xfffffffe,0xffffffff):
            for span in range(8):
                for delivered in range(10):
                    for off in range(-1,10):
                        p=packet(rng,9,(una+off)%M,16)
                        x=state(p,una,una+span,una+delivered)
                        check(p,x)
                        i=rng.randrange(36);check(p,put(x,i,bytes([x[i]^1])))
        # Preserve the parent's half-space frontier checks under a bound tuple.
        for _ in range(1200):
            una=rng.randrange(M)
            span=rng.choice([0,1,M//2-1,M//2,M//2+1,M-1,rng.randrange(M)])
            delivered=rng.choice([0,1,span,span+1,rng.randrange(M)])
            off=rng.choice([-1,0,1,delivered,delivered+1,span,rng.randrange(M)])
            p=packet(rng,9,(una+off)%M,16)
            x=state(p,una,una+span,una+delivered)
            check(p,x)
            i=rng.randrange(36)
            check(p,put(x,i,bytes([x[i]^1])))
        # The valid TCP-options path still observes the same tuple and frontier.
        opt=packet(rng,9,3,16,0,b"\x01"*4)
        optstate=state(opt,0xfffffffe,6,3)
        assert check(opt,optstate)[0]==64
        cases.append((opt,optstate,recv,True))
        for n in (0,35,36,72,73,74,65648,65649):
            check(raw,state(raw,0xfffffffe,6,3,n))
        for p,valid in ((raw[:-1],False),(packet(rng,9,3,17),False),(packet(rng,9,3,16,1),False),(packet(rng,19,3,16),False)):
            x=state(p if len(p)>=60 else raw,0xfffffffe,6,3);check(p,x,valid=valid);cases.append((p,x,recv,valid))
        corrupt=bytearray(raw);corrupt[56]^=1;cases.append((bytes(corrupt),st,recv,False))
        cases.extend([(raw,st[:72],recv,True),(raw,st,recv[:7],True),(packet(rng,9,3,16),st,recv,True)])
        for p,x,r,valid in cases:
            want=check(p,x,r,valid)
            for right in (False,True):guard(f,p,x,r,want,right);probes+=1
        # Native queue producer and consumer generate actual state; ACK must reverse its tuple.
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
        q=x[2];ack=bind(packet(rng,9,3,16),s)
        assert check(ack,s)[0]==BAD
        z=b["invoke"](frontier,s[60:69],s,q);assert z[0]==65 and u(z[1],69)==3
        assert check(bind(packet(rng,9,6,16),z[1]),z[1])[0]==BAD
        wrong=bytearray(ack);wrong[23]^=1;wrong=resign(wrong)
        assert invoke(old,wrong,z[1],recv)[0]==60 and check(wrong,z[1])[0]==BAD
        _,s=check(ack,z[1]);assert u(s,36)==3
        assert check(ack,s)==(60,s)
        x=b["invoke"](reserved,p2,b["request"](s[:69],8,2),z[2]);assert x[0]==63
        s=b["request"](x[1],9,3)+s[69:73]+b"?"*65
        z=b["invoke"](frontier,s[60:69],s,x[2]);assert z[0]==63 and u(z[1],69)==6
        _,s=check(bind(packet(rng,9,6,16),z[1]),z[1]);assert u(s,36)==6
        mutations=[
            (b"bool.and(tlocal,tremote)",b"bool.and(tremote,tremote)",24),
            (b"bool.and(tlocal,tremote)",b"bool.and(tlocal,tlocal)",8),
            (b"bool.and(tlport,trport)",b"bool.and(trport,trport)",42),
            (b"bool.and(tlport,trport)",b"bool.and(tlport,tlport)",40),
            (b"compare.eq(pv,sv)",b"compare.eq(pv,pv)",39),
        ]
        for i,(before,after,at) in enumerate(mutations):
            assert src.count(before)==1
            g,_,_=build(t,c,src.replace(before,after),"mutant"+str(i))
            p=bytearray(raw);p[at]^=1;p=resign(p)
            assert invoke(f,p,st,recv)==(BAD,st) and invoke(g,p,st,recv)[0]==60
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":probes,"mutants_rejected":len(mutations),"all_36_wire_tuple_bytes_checked":True,"parent_cross_tuple_ack_reproduced":True,"actual_two_packet_tuple_ack":True,"peer_authentication":False,"actual_nic_tx":False,"concurrent_transaction":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
