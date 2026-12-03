#!/usr/bin/env python3
"""Native ACK credit consistency and actual independent enqueue consumption."""
import argparse,json,pathlib,random,runpy,struct,tempfile
here=pathlib.Path(__file__).resolve().parent
p=runpy.run_path(here/"test_ipv6_tcp_ack_window_record.py")
e=runpy.run_path(here/"test_ipv6_tcp_send_enqueue.py")
b=p["b"]; S=here.parent/"src"; M=1<<32; H=M//2; MAX=65535<<14
w,u,reverse,prefix,record=(p[k] for k in ("w","u","reverse","prefix","record"))
build,sha,COMPILER,BAD,packet,resign=(p[k] for k in ("build","sha","COMPILER","BAD","packet","resign"))
def put(x,i,y):return x[:i]+y+x[i+len(y):]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_ack_credit_sync.hepta").read_bytes()
    parent=(S/"ipv6_tcp_ack_compose.hepta").read_bytes()
    assert src.split(b"fn ipv6_tcp_ack_compose(",1)[1]==parent.split(b"fn ipv6_tcp_ack_compose(",1)[1]
    rng=random.Random(202612022024);stats={str(i):0 for i in range(4)};stats["refused"]=0;probes=0
    t=e["S"]+e["D"]+struct.pack("!HH",1234,4321)
    def wire(t,seq,ack,win):
        q=bytearray(packet(rng,seq%M,ack%M,16,0,b""))
        q[8:44]=t;struct.pack_into("!H",q,54,win)
        return bytes(resign(q))
    def state(t,una,nxt,front,old,wl1,wl2,i=0,j=0):
        st=prefix(t,una,nxt,front)+record(t,i,j)+w(wl1)+w(wl2)+w(old)
        return put(put(st,44,w(old)),48,w(1460))
    def oracle(q,st,r,valid=True):
        if len(st)!=133 or u(st,44)!=u(st,129):return BAD,st
        win=p["oracle"](q,st[:121],r,valid)
        if win==BAD or u(st,129)>MAX:return BAD,st
        seq,ack=u(q,44),u(q,48);una=u(st,36);wl1,wl2=u(st,121),u(st,125)
        d=(seq-wl1)%M
        update=0<d<H or d==0 and (ack-wl2)%M<H
        new=put(st,36,w(ack))
        if update:new=put(put(new,121,w(seq)+w(ack)+w(win)),44,w(win))
        return int(ack!=una)+2*int(update),new
    with tempfile.TemporaryDirectory() as td:
        tmp=pathlib.Path(td);f,obj,txt=build(tmp,c,src,"sync")
        old,_,_=build(tmp,c,parent,"old")
        enqueue,_,_=e["build"](tmp,c,(S/"ipv6_tcp_send_enqueue.hepta").read_bytes(),"enqueue")
        ser,_,_=e["build"](tmp,c,(S/"ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def check(q,st,r,valid=True,guards=False):
            nonlocal probes
            want=oracle(q,st,r,valid);got=b["invoke"](f,q,st,r)
            assert got==want,(got,want)
            if got[0]!=BAD:
                prior=b["invoke"](old,q,st,r)
                assert prior[0]==got[0] and put(prior[1],44,got[1][44:48])==got[1]
                assert u(got[1],44)==u(got[1],129)
            stats["refused" if got[0]==BAD else str(got[0])]+=1
            if guards:
                for right in (False,True):b["guard"](f,q,st,r,want,right);probes+=1
            return got
        r=w(9)+w(8)
        # Fresh zero window must close the real existing enqueue credit gate.
        st=state(t,100,104,104,100,8,100)
        q=wire(reverse(t),9,104,0)
        v,new=check(q,st,r,guards=True);assert v==3 and u(new,44)==0
        oldstate=b["invoke"](old,q,st,r)[1]
        assert u(oldstate,44)==100 and u(oldstate,129)==0
        def data(nxt,body):
            x=e["invoke"](ser,e["req"](e["S"],e["D"],nxt,nxt,len(body),len(body),body),b"!"*(60+len(body)),struct.pack("!III",7,8,0)+b"?"*8)
            assert x[0]==60+len(body);return x[1]
        dw=data(104,b"abcde");slot=e["slot"](len(dw))
        assert e["invoke"](enqueue,dw,oldstate[:52],slot)[0]==65
        assert e["invoke"](enqueue,dw,new[:52],slot)==(BAD,new[:52],slot)
        # Actual synced state reused: reopen with scale 0, exact five-byte credit.
        v2,reopened=check(wire(reverse(t),9,104,5),new,r);assert v2==2
        send=e["invoke"](enqueue,dw,reopened[:52],slot)
        assert send==e["oracle"](dw,reopened[:52],slot) and send[0]==65 and u(send[1],40)==109
        assert e["invoke"](enqueue,data(104,b"abcdef"),reopened[:52],e["slot"](66))[0]==BAD
        # Stale advertised-window may advance UNA, but must not change either credit word.
        for ack in (100,104):
            for delta in (0,1,H-1,H,H+1,M-1):
                ss=state(t,100,104,104,7,9-delta,100)
                check(wire(reverse(t),9,ack,23),ss,r,guards=True)
        for badstate in (st[:-1],st+b"x",put(st,44,w(99)),put(st,129,w(99)),put(put(st,44,w(MAX+1)),129,w(MAX+1))):
            check(q,badstate,r,guards=True)
        check(q,st,r[:-1],False,True)
        corrupt=bytearray(q);corrupt[56]^=1;check(bytes(corrupt),st,r,False,True)
        for _ in range(3200):
            direction=rng.choice([t,reverse(t)]);una=rng.randrange(M);seq=rng.randrange(M)
            span=rng.choice([0,4,8,H-1,H]);front=rng.choice([0,span,span+1]);ack=(una+rng.choice([0,1,4,8,9,M-1]))%M
            ss=state(direction,una,una+span,una+front,rng.choice([0,MAX,MAX+1,rng.randrange(MAX+1)]),seq-rng.choice([0,1,H-1,H,H+1,M-1]),ack-rng.choice([0,1,H,H+1]),rng.randrange(15),rng.randrange(15))
            if rng.randrange(5)==0:ss=put(ss,44,w(u(ss,44)^1))
            check(wire(reverse(direction),seq,ack,rng.randrange(65536)),ss,w(seq)+w(8))
        assert all(stats[str(i)] for i in range(4))
        variants=[
            (b"compare.eq(legacy,canonical)",b"compare.eq(legacy,legacy)",q,put(st,44,w(99))),
            (b"compare.ne(masked,zero)",b"compare.eq(masked,zero)",q,st),
            (b"call(ps,pa44,credit)",b"call(ps,pa129,credit)",q,st),
        ]
        for i,(before,after,qq,ss) in enumerate(variants):
            assert src.count(before)==1
            m,_,_=build(tmp,c,src.replace(before,after,1),f"mutant{i}")
            assert b["invoke"](m,qq,ss,r)!=oracle(qq,ss,r),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,
          "stats":stats,"guard_probes":probes,"mutants_rejected":len(variants),"old_split_credit_reproduced":True,
          "actual_enqueue_zero_window_refused":True,"actual_reopen_exact_credit":True,"exclusive_disjoint_snapshot_only":True,
          "concurrent_publication":False,"actual_nic_rx":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
