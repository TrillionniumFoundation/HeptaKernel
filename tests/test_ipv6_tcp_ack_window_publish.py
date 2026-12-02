#!/usr/bin/env python3
"""Exclusive snapshot window publication after actual native ACK admission."""
import argparse,json,pathlib,random,runpy,struct,tempfile
here=pathlib.Path(__file__).resolve().parent
p=runpy.run_path(here/"test_ipv6_tcp_ack_window_record.py")
a,b=p["a"],p["b"]
S=here.parent/"src"; M=1<<32; H=M//2; MAX=65535<<14
w,u,reverse,prefix,record=(p[k] for k in ("w","u","reverse","prefix","record"))
build,sha,COMPILER,BAD,packet,resign=(p[k] for k in ("build","sha","COMPILER","BAD","packet","resign"))
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_ack_window_publish.hepta").read_bytes()
    parent=(S/"ipv6_tcp_ack_window_record.hepta").read_bytes()
    tail=src.split(b"fn ipv6_tcp_ack_window_record(",1)[1]
    assert tail.replace(b'{"value":133}',b'{"value":121}',1)==parent.split(b"fn ipv6_tcp_ack_window_record(",1)[1]
    rng=random.Random(202612021826);stats={"published":0,"refused":0};probes=0
    t=p["A"]+p["B"]+struct.pack("!HH",1234,4321)
    def wire(t,seq,ack,window=32,flags=16,n=0):
        q=bytearray(packet(rng,seq%M,ack%M,flags,n,b""))
        q[8:40]=t[:32];q[40:44]=t[32:36];struct.pack_into("!H",q,54,window)
        return bytes(resign(q))
    # Independent serial comparison by lifting into a half-open interval.
    def cmp_serial(old,new):
        return new==old or old< (new if new>=old else new+M)<old+H
    with tempfile.TemporaryDirectory() as td:
        tmp=pathlib.Path(td);f,obj,txt=build(tmp,c,src,"publish")
        decoder,_,_=build(tmp,c,parent,"decode")
        def expected(q,st,r,valid=True):
            if len(st)!=133:return BAD,st
            win=p["oracle"](q,st[:121],r,valid)
            if win==BAD:return BAD,st
            seq,ack=u(q,44),u(q,48);wl1,wl2,oldwin=(u(st,i) for i in (121,125,129))
            ok=oldwin<=MAX and cmp_serial(wl1,seq) and (seq!=wl1 or cmp_serial(wl2,ack))
            return (win,st[:121]+w(seq)+w(ack)+w(win)) if ok else (BAD,st)
        def check(q,st,r,valid=True,guards=False):
            nonlocal probes
            want=expected(q,st,r,valid)
            got=b["invoke"](f,q,st,r)
            assert got==want,(got,want,q.hex(),st.hex())
            if len(st)==133:
                assert a["invoke"](decoder,q,st[:121],r)==p["oracle"](q,st[:121],r,valid)
            stats["refused" if got[0]==BAD else "published"]+=1
            if guards:
                for right in (False,True):b["guard"](f,q,st,r,want,right);probes+=1
            return got
        r=w(9)+w(8);base=prefix(reverse(t))+record(t,2,3)
        q=wire(t,9,3)
        # Explicit boundary cases exercise both serial comparisons separately.
        cases=[]
        for ds in (0,1,H-1,H,H+1,M-1):
            for da in (0,1,H-1,H,H+1,M-1):
                cases.append((q,base+w(9-ds)+w(3-da)+w(17),r,True))
        cases.extend([(q,base+w(9)+w(3)+w(MAX+1),r,True),
                      (q,base+w(9)+w(3)+w(MAX),r,True),
                      (q,base+w(9)+w(3)+w(0),r,True)])
        st=base+w(8)+w(2)+w(17)
        cases.extend([(q,st[:-1],r,True),(q,st+b'x',r,True),(q,st,r[:-1],False),
                      (q[:-1],st,r,False),(wire(t,9,3,flags=17),st,r,False),
                      (wire(t,9,3,n=1),st,r,False),(wire(t,19,3),st,r,False),
                      (wire(t,9,6),st,r,True),(q,st[:73]+record(t,15,3)+st[121:],r,True)])
        corrupt=bytearray(q);corrupt[56]^=1;cases.append((bytes(corrupt),st,r,False))
        for case in cases:check(*case,guards=True)
        # Feed actual resulting state into the next invocation across wrap.
        q1=wire(t,0xffffffff,0xffffffff,100); q2=wire(t,0,0,20)
        r0=w(0xffffffff)+w(8)
        s0=prefix(reverse(t),0xfffffffe,6,3)+record(t,2,3)+w(0xfffffffe)+w(0xfffffffe)+w(1)
        v1,s1=check(q1,s0,r0);assert v1==400
        v2,s2=check(q2,s1,r0);assert v2==80
        assert check(q1,s2,r0)==(BAD,s2)
        assert check(wire(t,0,0,0),s2,r0)[0]==0
        for _ in range(4000):
            direction=rng.choice([t,reverse(t)]);una=rng.randrange(M)
            seq=rng.randrange(M);ack=(una+rng.randrange(9))%M
            rr=w(seq)+w(8)
            ds=rng.choice([0,1,H-1,H,H+1,M-1,rng.randrange(M)])
            da=rng.choice([0,1,H-1,H,H+1,M-1,rng.randrange(M)])
            base=prefix(reverse(direction),una,una+8,una+8)+record(t,rng.randrange(15),rng.randrange(15))
            ss=base+w(seq-ds)+w(ack-da)+w(rng.choice([0,MAX,MAX+1,rng.randrange(MAX+1)]))
            check(wire(direction,seq,ack,rng.randrange(65536)),ss,rr)
        # Mutation controls use independent expected bytes, not return status alone.
        variants=[
            (b"compare.lt(ds,half)",b"compare.le(ds,half)",q,st[:121]+w(9-H)+w(3)+w(17),r),
            (b"compare.lt(da,half)",b"compare.le(da,half)",q,st[:121]+w(9)+w(3-H)+w(17),r),
            (b"bool.and(equal,ackok)",b"bool.and(ackok,ackok)",q,st[:121]+w(10)+w(3)+w(17),r),
            (b"compare.le(oldwin,maxwin)",b"compare.le(oldwin,oldwin)",q,st[:121]+w(8)+w(2)+w(MAX+1),r),
            (b'call(pb,a,pseq)',b'call(pb,a,pack)',q,st,r),
            (b'call(pb,c,pack)',b'call(pb,c,pseq)',q,st,r),
            (b'call(pb,d,pv)',b'call(pb,d,pack)',q,st,r),
        ]
        for i,(old,new,qq,ss,rr) in enumerate(variants):
            assert src.count(old)==1
            mutant,_,_=build(tmp,c,src.replace(old,new,1),f"mutant{i}")
            assert b["invoke"](mutant,qq,ss,rr)!=expected(qq,ss,rr),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,
          "stats":stats,"guard_probes":probes,"mutants_rejected":len(variants),
          "actual_wrap_state_reused":True,"native_window_publication":True,
          "exclusive_disjoint_snapshot_only":True,"live_connection_authority":False,
          "concurrent_publication":False,"actual_nic_rx":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
