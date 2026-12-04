#!/usr/bin/env python3
"""Independent pure ACK and ordered sender-window publication in one native call."""
import argparse,json,pathlib,random,runpy,struct,tempfile
here=pathlib.Path(__file__).resolve().parent
p=runpy.run_path(here/"test_ipv6_tcp_ack_window_record.py")
b=p["b"]; a=p["a"]
S=here.parent/"src"; M=1<<32; H=M//2; MAX=65535<<14
w,u,reverse,prefix,record=(p[k] for k in ("w","u","reverse","prefix","record"))
build,sha,COMPILER,BAD,packet,resign=(p[k] for k in ("build","sha","COMPILER","BAD","packet","resign"))
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_ack_compose.hepta").read_bytes()
    parent=(S/"ipv6_tcp_ack_window_publish.hepta").read_bytes()
    assert src.split(b"fn ipv6_tcp_ack_window_publish(",1)[1]==parent.split(b"fn ipv6_tcp_ack_window_publish(",1)[1]
    rng=random.Random(202612021923);stats={str(i):0 for i in (0,1,2,3)};stats["refused"]=0;probes=0
    t=p["A"]+p["B"]+struct.pack("!HH",1234,4321)
    def wire(t,seq,ack,window=32,flags=16,n=0):
        q=bytearray(packet(rng,seq%M,ack%M,flags,n,b""))
        q[8:40]=t[:32];q[40:44]=t[32:36];struct.pack_into("!H",q,54,window)
        return bytes(resign(q))
    def oracle(q,st,r,valid=True):
        if len(st)!=133:return BAD,st
        win=p["oracle"](q,st[:121],r,valid)
        if win==BAD or u(st,129)>MAX:return BAD,st
        seq,ack=u(q,44),u(q,48);una=u(st,36);wl1,wl2=u(st,121),u(st,125)
        d=(seq-wl1)%M
        update=(0<d<H or d==0 and (ack-wl2)%M<H)
        new=st[:36]+w(ack)+st[40:121]+(w(seq)+w(ack)+w(win) if update else st[121:])
        return int(ack!=una)+2*int(update),new
    with tempfile.TemporaryDirectory() as td:
        tmp=pathlib.Path(td);f,obj,txt=build(tmp,c,src,"compose")
        old,_,_=build(tmp,c,parent,"window")
        ackold,_,_=build(tmp,c,(S/"ipv6_tcp_ack_tuple.hepta").read_bytes(),"ack")
        def check(q,st,r,valid=True,guards=False):
            nonlocal probes
            want=oracle(q,st,r,valid);got=b["invoke"](f,q,st,r)
            assert got==want,(got,want,q.hex(),st.hex())
            if len(st)==133 and want[0]!=BAD:
                ow=b["invoke"](old,q,st,r)
                oa=b["invoke"](ackold,q,st[:73],r)
                assert oa[0]!=BAD and oa[1]==want[1][:73]
                assert ow[1][121:]==want[1][121:] and (ow[0]!=BAD)==bool(want[0]&2)
            stats["refused" if got[0]==BAD else str(got[0])]+=1
            if guards:
                for right in (False,True):b["guard"](f,q,st,r,want,right);probes+=1
            return got
        r=w(9)+w(8);base=prefix(reverse(t))+record(t,2,3)
        q=wire(t,9,3);st=base+w(8)+w(2)+w(17)
        # All four outcomes, including an advancing ACK with a stale window.
        for ack in (0xfffffffe,3):
            for ds in (0,1,H-1,H,H+1,M-1):
                for da in (0,1,H-1,H,H+1,M-1):
                    check(wire(t,9,ack),base+w(9-ds)+w(ack-da)+w(17),r,guards=True)
        cases=[(q,st[:-1],r,True),(q,st+b'x',r,True),(q,st,r[:-1],False),
               (q[:-1],st,r,False),(wire(t,9,3,flags=17),st,r,False),
               (wire(t,9,3,n=1),st,r,False),(wire(t,19,3),st,r,False),
               (wire(t,9,6),st,r,True),(q,st[:121]+w(8)+w(2)+w(MAX+1),r,True),
               (q,st[:73]+record(t,15,3)+st[121:],r,True)]
        corrupt=bytearray(q);corrupt[56]^=1;cases.append((bytes(corrupt),st,r,False))
        for row in cases:check(*row,guards=True)
        r0=w(0xffffffff)+w(8)
        s0=prefix(reverse(t),0xfffffffe,6,3)+record(t,2,3)+w(0)+w(0xfffffffe)+w(17)
        # Actual native state is reused; first ACK advances with no window update.
        v1,s1=check(wire(t,0xffffffff,0xffffffff,100),s0,r0);assert v1==1 and s1[121:]==s0[121:]
        v2,s2=check(wire(t,0,0,20),s1,r0);assert v2==3 and u(s2,129)==80
        assert check(wire(t,0xffffffff,0xffffffff,100),s2,r0)==(BAD,s2)
        assert check(wire(t,0,0,0),s2,r0)[0]==2
        for _ in range(4500):
            direction=rng.choice([t,reverse(t)]);una=rng.randrange(M);seq=rng.randrange(M)
            off=rng.choice([0,1,8,9,M-1]);ack=(una+off)%M;rr=w(seq)+w(8)
            ds=rng.choice([0,1,H-1,H,H+1,M-1,rng.randrange(M)])
            da=rng.choice([0,1,H-1,H,H+1,M-1,rng.randrange(M)])
            bb=prefix(reverse(direction),una,una+8,una+8)+record(t,rng.randrange(15),rng.randrange(15))
            ss=bb+w(seq-ds)+w(ack-da)+w(rng.choice([0,MAX,MAX+1,rng.randrange(MAX+1)]))
            check(wire(direction,seq,ack,rng.randrange(65536)),ss,rr)
        assert all(stats[str(i)]>0 for i in range(4))
        variants=[
            (b"compare.le(oldwin,maxwin)",b"compare.le(oldwin,oldwin)",q,st[:121]+w(8)+w(2)+w(MAX+1)),
            (b"compare.ne(wres,wb)",b"compare.eq(wres,wb)",q,st),
            (b"compare.ne(au,aa)",b"compare.eq(au,aa)",q,st),
            (b'call(pb,at,pa)',b'call(pb,at,pflags)',q,st),
            (b'bit.or(pflags,one)',b'bit.or(pflags,pflags)',q,st),
        ]
        for i,(before,after,qq,ss) in enumerate(variants):
            assert before in src
            mutant,_,_=build(tmp,c,src.replace(before,after,1),f"mutant{i}")
            assert b["invoke"](mutant,qq,ss,r)!=oracle(qq,ss,r),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,
          "stats":stats,"guard_probes":probes,"mutants_rejected":len(variants),
          "actual_wrap_state_reused":True,"independent_ack_and_window_publication":True,
          "exclusive_disjoint_snapshot_only":True,"live_connection_authority":False,
          "concurrent_publication":False,"actual_nic_rx":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
