#!/usr/bin/env python3
"""Real native queued delivery revalidates current mirrored credit and tuple."""
import argparse,json,pathlib,random,runpy,struct,tempfile
here=pathlib.Path(__file__).resolve().parent
p=runpy.run_path(here/"test_ipv6_tcp_egress_frontier.py")
a=runpy.run_path(here/"test_ipv6_tcp_ack_window_record.py")
build,sha,COMPILER,BAD,invoke,guard,req,state,put,meta,request,MAX,S,D,N,pair=(p[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","req","state","put","meta","request","MAX","S","D","N","pair"))
src=here.parent/"src"; M=1<<32; WIN=65535<<14
w,u=p["w"],p["u"]
def oracle(ticket,st,q):
    bad=(BAD,st,q)
    if not 133<=len(st)<=65708 or len(q)!=2*N:return bad
    old=p["oracle"](ticket,st[:73]+st[133:],q)
    if old[0]==BAD:return bad
    credit=u(st,129);mss=u(st,48);payload=old[0]-60
    if u(st,44)!=credit or credit>WIN or mss>65515 or payload>mss:return bad
    if (u(st,69)-u(st,36))%M+payload>credit or q[N+12:N+48]!=st[:36]:return bad
    return old[0],old[1][:73]+st[73:133]+old[1][73:],old[2]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=(src/"ipv6_tcp_egress_credit.hepta").read_bytes()
    rng=random.Random(202612022127);stats={"accepted":0,"refused":0};probes=0
    with tempfile.TemporaryDirectory() as td:
        t=pathlib.Path(td);f,obj,txt=build(t,c,source,"credit")
        old,_,_=build(t,c,(src/"ipv6_tcp_egress_frontier.hepta").read_bytes(),"frontier")
        producer,_,_=build(t,c,(src/"ipv6_tcp_send_egress_reserved.hepta").read_bytes(),"producer")
        ser,_,_=build(t,c,(src/"ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        ack,_,_=build(t,c,(src/"ipv6_tcp_ack_credit_sync.hepta").read_bytes(),"ack")
        def wire(seq,body):
            z=invoke(ser,req(S,D,seq,seq,len(body),len(body),body),b"!"*(60+len(body)),struct.pack("!III",7,8,0)+b"?"*8)
            assert z[0]==60+len(body);return z[1]
        def produce(seq,body,second=None,una=None):
            una=seq if una is None else una;raw=wire(seq,body)
            s=meta(state(una,seq,WIN,65515),4,4,0)
            x=invoke(producer,raw,s,pair());assert x[0]==len(raw)
            z=invoke(producer,raw,request(x[1],5,2),x[2]);assert z[0]==len(raw)
            if second is not None:
                raw2=wire((seq+len(body))%M,second)
                z=invoke(producer,raw2,request(z[1],6,0),z[2]);assert z[0]==len(raw2)
            g=struct.unpack_from("!Q",z[1],52)[0]
            s=request(z[1],g,3)+w(seq)
            s+=a["record"](s[:36],0,0)+w(8)+w(una)+w(WIN)
            assert len(s)==133
            return s+b"?"*min(len(raw)+2,65575),z[2],raw
        def check(st,q,ticket=None,guards=False):
            nonlocal probes
            ticket=st[60:69] if ticket is None else ticket
            want=oracle(ticket,st,q);got=invoke(f,ticket,st,q)
            assert got==want,(got[0],want[0],st[:133].hex())
            stats["accepted" if got[0]!=BAD else "refused"]+=1
            if guards:
                for right in (False,True):guard(f,ticket,st,q,want,right);probes+=1
            return got
        def advertise(st,win,seq=9,ackno=None):
            if ackno is None:ackno=u(st,36)
            raw=bytearray(a["packet"](rng,seq,ackno,16,0,b""))
            raw[8:44]=a["reverse"](st[:36]);struct.pack_into("!H",raw,54,win)
            raw=bytes(a["resign"](raw))
            res=a["b"]["invoke"](ack,raw,st[:133],w(seq)+w(8))
            assert res[0]&2 and res[0]!=BAD and u(res[1],44)==u(res[1],129)==win
            return res[1]+st[133:]
        st,q,raw=produce(100,b"abcde",second=b"xyz")
        assert check(st,q,guards=True)[0]==65
        closed=advertise(st,0)
        assert invoke(old,closed[60:69],closed[:73]+closed[133:],q)[0]==65
        assert check(closed,q,guards=True)==(BAD,closed,q)
        short=advertise(closed,4);assert check(short,q,guards=True)[0]==BAD
        opened=advertise(short,5);z=check(opened,q,guards=True)
        assert z[0]==65 and z[1][133:]==raw+b"??" and u(z[1],69)==105 and u(z[1],40)==108
        assert z[1][73:133]==opened[73:133] and z[2][:N]==q[:N]
        # Reserved cursor may exceed credit: only the delivered segment must fit.
        assert (u(opened,40)-u(opened,36))%M==8
        # Consume the first actual packet, accept a genuine ACK of its delivered
        # bytes, then reuse the returned generation/state to send the second.
        advanced=advertise(z[1],3,ackno=105)
        assert u(advanced,36)==105 and u(advanced,69)==105
        g=struct.unpack_from("!Q",advanced,52)[0]
        raw2=wire(105,b"xyz")
        moved=invoke(producer,raw2,request(advanced[:69],g,2),z[2])
        assert moved[0]==63
        ss=request(moved[1],g+1,3)+advanced[69:133]+b"?"*65
        done=check(ss,moved[2],guards=True)
        assert done[0]==63 and u(done[1],69)==108 and done[1][133:]==raw2+b"??"
        assert u(done[2],0)==u(done[2],N)==0 and done[1][73:133]==advanced[73:133]
        wrap,qw,_=produce(0xfffffffe,b"abcde",una=0xfffffffa)
        wrap8=advertise(wrap,8);wrap9=advertise(wrap8,9)
        assert check(wrap8,qw,guards=True)[0]==BAD
        assert u(check(wrap9,qw,guards=True)[1],69)==3
        mismatch=put(opened,129,w(6))
        badtuple=put(q,N+12,bytes([q[N+12]^1]))
        assert invoke(old,opened[60:69],opened[:73]+opened[133:],badtuple)[0]==65
        for s,qq in [(mismatch,q),(put(opened,48,w(4)),q),(put(opened,48,w(65516)),q),
                     (put(put(opened,44,w(WIN+1)),129,w(WIN+1)),q),(opened,badtuple),
                     (opened[:132],q),(opened[:-3],q),(opened,q[:-1]),(opened,q+b"x")]:
            assert check(s,qq,guards=True)[0]==BAD
        for i in range(36):
            assert check(opened,put(q,N+12+i,bytes([q[N+12+i]^1])))[0]==BAD
        for _ in range(240):
            seq=rng.randrange(M);sent=rng.randrange(80);body=rng.randbytes(rng.randrange(1,150))
            x,y,_=produce(seq,body,rng.randbytes(3) if rng.randrange(2) else None,(seq-sent)%M)
            win=rng.choice([0,sent+len(body)-1,sent+len(body),WIN,WIN+1])
            x=put(put(x,44,w(win)),129,w(win))
            if rng.randrange(5)==0:x=put(x,129,w(win^1))
            if rng.randrange(5)==0:x=put(x,48,w(len(body)-1))
            if rng.randrange(5)==0:y=put(y,N+12,bytes([y[N+12]^1]))
            check(x,y)
        big,bq,br=produce(0,b"x"*65515)
        big=put(put(big,44,w(65515)),129,w(65515))
        assert check(big,bq,guards=True)[1][133:133+65575]==br
        mutants=[
            (b"compare.eq(legacy,canonical)",b"compare.eq(legacy,legacy)",mismatch,q),
            (b"compare.le(endflight,winwide)",b"compare.le(winwide,winwide)",closed,q),
            (b"compare.le(payload,mss)",b"compare.le(payload,payload)",put(opened,48,w(4)),q),
            (b"compare.eq(a,b)",b"compare.eq(a,a)",opened,badtuple),
            (b"int.add.wrap(sentwide,paywide)",b"int.add.wrap(paywide,paywide)",wrap9,qw),
        ]
        for i,(before,after,ss,qq) in enumerate(mutants):
            assert source.count(before)==1,(i,before)
            m,_,_=build(t,c,source.replace(before,after,1),f"mutant{i}")
            assert invoke(m,ss[60:69],ss,qq)!=oracle(ss[60:69],ss,qq),i
        assert all(stats.values())
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,
            "stats":stats,"guard_probes":probes,"mutants_rejected":len(mutants),
            "actual_ack_zero_window_retains_egress":True,"actual_ack_reopen_delivers_first":True,
            "pending_reservation_excluded_from_delivery_credit":True,"actual_second_delivery_after_ack":True,"actual_nic_tx":False,
            "concurrent_publication":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
