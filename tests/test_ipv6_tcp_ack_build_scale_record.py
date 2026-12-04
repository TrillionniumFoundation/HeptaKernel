#!/usr/bin/env python3
"""Bind outgoing ACK's scale to an independently initialized transcript record."""
import argparse,json,pathlib,random,runpy,struct,tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_build_frontier.py"))
s=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_syn_record.py"))
build,sha,COMPILER,BAD,invoke,guard,S,w,u=(a[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","S","w","u"))
pkt,ws,A,B,put=(s[k] for k in ("pkt","ws","A","B","put"))
M=1<<32
def reverse(t):return t[16:32]+t[:16]+t[34:36]+t[32:34]
def oracle(q,o,r):
    if len(q)!=73 or not 96<=len(r)<=65631:return BAD,o,r
    rec=r[-48:];fifo=r[:-48]
    if fifo[-36:]!=q[:36]:return BAD,o,r
    i,j,enabled,marker=rec[44:]
    if marker!=1 or enabled not in (0,1) or i>14 or j>14 or not enabled and (i or j):return BAD,o,r
    direct=q[:36]==rec[:36];rev=q[:36]==reverse(rec[:36])
    if direct==rev:return BAD,o,r
    result,output,_=a["oracle"](q+bytes([i if direct else j]),o,fifo)
    return result,output,r
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_ack_build_scale_record.hepta").read_bytes()
    rng=random.Random(202612021533);stats={"accepted":0,"refused":0};probes=0
    t=A+B+struct.pack("!HH",1234,4321)
    out=b"!"*72
    def state(t,una=0xfffffffe,nxt=6,front=3):
        return t+w(una)+w(nxt)+bytes(25)+w(front)
    def fifo(t,cap=32,used=0,rcv=7):
        return struct.pack("!III",rcv,cap-used,used)+b"?"*cap+t
    def record(t,i,j,flag=1,marker=1):
        return t+w(0)+w(18)+bytes([i,j,flag,marker])
    q=state(t);rr=fifo(t)+record(t,2,3)
    with tempfile.TemporaryDirectory() as td:
        tmp=pathlib.Path(td);f,obj,txt=build(tmp,c,src,"ack_scale_record")
        old,_,_=build(tmp,c,(S/"ipv6_tcp_ack_build_frontier.hepta").read_bytes(),"old")
        init,_,_=build(tmp,c,(S/"ipv6_tcp_syn_record.hepta").read_bytes(),"init")
        def check(q,o,r):
            want=oracle(q,o,r);got=invoke(f,q,o,r)
            assert got==want,(got[0],want[0],len(q),len(o),len(r),r[-48:].hex())
            stats["refused" if got[0]==BAD else "accepted"]+=1
            return got
        def win(g):return int.from_bytes(g[1][54:56],"big")
        # Actual native SYN record, both local directions and legacy caller-scale contrast.
        p1=pkt(A,B,1234,4321,0xffffffff,0,2,ws(2))
        p2=pkt(B,A,4321,1234,17,0,18,ws(3))
        x=invoke(init,p1,p2,bytes(48));assert x[0]==48
        assert x[2]==rr[-48:]
        direct=check(q,out,fifo(t)+x[2])
        backward=check(state(reverse(t)),out,fifo(reverse(t))+x[2])
        legacy=invoke(old,q+b"\0",out,fifo(t))
        assert [win(direct),win(backward),win(legacy)]==[8,4,32]
        # No caller scale byte admitted; output and receive bytes remain unchanged on refusal.
        assert check(q+b"\0",out,rr)[0]==BAD
        cases=[(q,out,rr),(q[:-1],out,rr),(q+b"\0",out,rr),(q,out[:59],rr),
            (q,out,rr[:95]),(q,out,rr[:-48]),(q,out,fifo(t)+record(t,0,0,0)),
            (q,out,fifo(t)+record(t,2,3,0)),(q,out,fifo(t)+record(t,2,3,2)),
            (q,out,fifo(t)+record(t,2,3,1,0)),(q,out,fifo(t)+record(t,15,3)),
            (q,out,fifo(t)+record(t,2,15)),(state(t,0,0x80000000,0),out,rr)]
        for off in range(36):
            cases.append((q,out,put(rr,len(rr)-48+off,bytes([rr[-48+off]^1]))))
            cases.append((q,out,put(rr,len(rr)-84+off,bytes([rr[-84+off]^1]))))
        same=A+A+struct.pack("!HH",1234,1234)
        cases.append((state(same),out,fifo(same)+record(same,2,3)))
        for qq,oo,r in cases:
            expected=check(qq,oo,r)
            for right in (False,True):guard(f,qq,oo,r,expected,right);probes+=1
        for direction in (t,reverse(t)):
            for i in (0,1,2,7,14,15,255):
                for j in (0,1,3,14,15,255):
                    for flag in (0,1,2):
                        for cap in (0,1,32,65535):
                            check(state(direction),out,fifo(direction,cap,cap//3)+record(t,i,j,flag))
        for _ in range(1000):
            direction=rng.choice([t,reverse(t)])
            cap=rng.randrange(257);used=rng.randrange(cap+1)
            una=rng.randrange(M);span=rng.choice([0,1,M//2-1,M//2,rng.randrange(M)])
            sent=rng.choice([0,span,(span+1)%M,rng.randrange(M)])
            rec=record(t,rng.randrange(16),rng.randrange(16),rng.randrange(3),rng.choice([0,1,1]))
            check(state(direction,una,(una+span)%M,(una+sent)%M),out,fifo(direction,cap,used)+rec)
        badtuple=put(rr,len(rr)-48,bytes([rr[-48]^1]))
        badfifo=put(rr,len(rr)-84,bytes([rr[-84]^1]))
        variants=[
          (b"compare.eq(init,one)",b"compare.eq(init,init)",q,fifo(t)+record(t,2,3,1,0)),
          (b"compare.le(flag,one)",b"compare.le(flag,flag)",q,fifo(t)+record(t,2,3,2)),
          (b"branch good directions(dq,dr,db,di,ds) invalid()",b"branch good directions(dq,dr,db,di,ds) directions(dq,dr,db,di,ds)",q,fifo(t)+record(t,2,3,0)),
          (b"direct_only(reverse,ti) reverse_only(reverse,ts)",b"direct_only(reverse,ts) reverse_only(reverse,ts)",q,rr),
          (b"direct_only(reverse,ti) reverse_only(reverse,ts)",b"direct_only(reverse,ti) reverse_only(reverse,ti)",state(reverse(t)),fifo(reverse(t))+record(t,2,3)),
          (b"call(tq,tr,q0,tb,n36)",b"call(tq,tr,q0,tb,q0)",q,badtuple),
          (b"branch matched record_gate(fq,fo,fr,fl) refuse()",b"branch matched record_gate(fq,fo,fr,fl) record_gate(fq,fo,fr,fl)",q,badfifo),
          (b"branch do_rev invalid() selected(do_scale)",b"branch do_rev selected(do_scale) selected(do_scale)",state(same),fifo(same)+record(same,2,3)),
        ]
        for i,(before,after,qq,r) in enumerate(variants):
            assert src.count(before)==1,(i,src.count(before))
            g,_,_=build(tmp,c,src.replace(before,after),"mutant"+str(i))
            assert invoke(g,qq,out,r)!=oracle(qq,out,r),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,
            "stats":stats,"guard_probes":probes,"mutants_rejected":len(variants),"native_record_ack_windows":[8,4,32],
            "caller_scale_byte_refused":True,"same_endpoint_ambiguity_refused":True,"actual_nic_tx":False,
            "live_connection_authority":False,"concurrent_transaction":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
