#!/usr/bin/env python3
"""Read-only, transcript-bound peer advertised-window decode after pure ACK admission."""
import argparse,json,pathlib,random,runpy,struct,tempfile
here=pathlib.Path(__file__).resolve().parent
a=runpy.run_path(here/"test_ipv6_tcp_ack_input.py")
b=runpy.run_path(here/"test_ipv6_tcp_ack_apply.py")
s=runpy.run_path(here/"test_ipv6_tcp_syn_record.py")
o=runpy.run_path(here/"test_ipv6_tcp_ack_build_scale_record.py")
build,sha,COMPILER,BAD,packet,resign,invoke,guard=(a[k] for k in ("build","sha","COMPILER","BAD","packet","resign","invoke","guard"))
A,B,pkt,ws,put=(s[k] for k in ("A","B","pkt","ws","put"))
S=here.parent/"src"; M=1<<32
def w(v):return struct.pack("!I",v%M)
def u(v,i):return int.from_bytes(v[i:i+4],"big")
def reverse(t):return t[16:32]+t[:16]+t[34:36]+t[32:34]
def tuple_of(p):return p[8:40]+p[40:44]
def prefix(t,una=0xfffffffe,nxt=6,front=3):
    return t+w(una)+w(nxt)+bytes(25)+w(front)
def record(t,i,j,flag=1,marker=1):
    return t+w(0)+w(18)+bytes([i,j,flag,marker])
def oracle(p,st,r,valid=True):
    if not valid or len(st)!=121 or len(r)!=8 or len(p)<60:return BAD
    t=tuple_of(p)
    if st[:36]!=reverse(t):return BAD
    una,nxt,front=(u(st,i) for i in (36,40,69))
    ack=u(p,48);span=(nxt-una)%M;delivered=(front-una)%M;delta=(ack-una)%M
    if span>=M//2 or delivered>span or delta>delivered:return BAD
    rec=st[73:];i,j,f,m=rec[44:]
    if i>14 or j>14 or f not in (0,1) or m!=1 or not f and (i or j):return BAD
    direct=t==rec[:36];rev=t==reverse(rec[:36])
    if direct==rev:return BAD
    return int.from_bytes(p[54:56],"big")<<(i if direct else j)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_ack_window_record.hepta").read_bytes()
    parent=(S/"ipv6_tcp_ack_tuple.hepta").read_bytes()
    assert src.split(b"fn tuple_equal(",1)[1]==parent.split(b"fn tuple_equal(",1)[1]
    rng=random.Random(202612021625);stats={"accepted":0,"refused":0};probes=0
    t=A+B+struct.pack("!HH",1234,4321);r=w(9)+w(8)
    def wire(t,window=32,ack=3,seq=9,flags=16,n=0,opts=b""):
        p=bytearray(packet(rng,seq,ack%M,flags,n,opts))
        p[8:40]=t[:32];p[40:44]=t[32:36];struct.pack_into("!H",p,54,window)
        return bytes(resign(p))
    with tempfile.TemporaryDirectory() as td:
        tmp=pathlib.Path(td);f,obj,txt=build(tmp,c,src,"ack_window")
        old,_,_=build(tmp,c,parent,"parent")
        init,_,_=build(tmp,c,(S/"ipv6_tcp_syn_record.hepta").read_bytes(),"init")
        outbound,_,_=build(tmp,c,(S/"ipv6_tcp_ack_build_scale_record.hepta").read_bytes(),"outbound")
        def check(p,st,recv=r,valid=True):
            want=oracle(p,st,recv,valid);got=invoke(f,p,st,recv)
            assert got==want,(got,want,p[:60].hex(),st.hex())
            stats["refused" if got==BAD else "accepted"]+=1
            return got
        x=s["invoke"](init,pkt(A,B,1234,4321,0xffffffff,0,2,ws(2)),
                      pkt(B,A,4321,1234,17,0,18,ws(3)),bytes(48))
        assert x[0]==48 and x[2]==record(t,2,3)
        st=prefix(reverse(t))+x[2];p=wire(t)
        assert check(p,st)==128 and check(wire(reverse(t)),prefix(t)+x[2])==256
        assert b["invoke"](old,p,st[:73],r)[0]==60
        # Actual earlier HIA outgoing ACK serializer -> native incoming decoder.
        roundtrip=[]
        for direction in (t,reverse(t)):
            out=o["invoke"](outbound,prefix(direction),b"!"*60,
                struct.pack("!III",7,32,0)+b"?"*32+direction+x[2])
            assert out[0]==60
            got=check(out[1],prefix(reverse(direction),6,10,8)+x[2],w(3)+w(8))
            roundtrip.append(got)
        assert roundtrip==[32,32]
        cases=[(p,st,r,True),(p,st[:-1],r,True),(p,st+b"x",r,True),
               (p,st,r[:-1],True),(p[:-1],st,r,False),
               (wire(t,flags=17),st,r,False),(wire(t,n=1),st,r,False),
               (wire(t,seq=19),st,r,False),(wire(t,opts=b"\x01"*4),st,r,True),
               (wire(t,ack=6),st,r,True),(wire(t,ack=0xfffffffd),st,r,True)]
        bad=bytearray(p);bad[56]^=1;cases.append((bytes(bad),st,r,False))
        for off in range(36):
            for at in (off,73+off):
                cases.append((p,put(st,at,bytes([st[at]^1])),r,True))
        for i,j,flag,marker in ((15,3,1,1),(2,15,1,1),(2,3,0,1),(0,0,0,1),(2,3,2,1),(2,3,1,0)):
            cases.append((p,prefix(reverse(t))+record(t,i,j,flag,marker),r,True))
        same=A+A+struct.pack("!HH",1234,1234)
        cases.append((wire(same),prefix(same)+record(same,2,3),r,True))
        for p0,st0,r0,v in cases:
            want=check(p0,st0,r0,v)
            for right in (False,True):guard(f,p0,st0,r0,want,right);probes+=1
        for direction in (t,reverse(t)):
            for scale in range(15):
                for win in (0,1,255,256,32768,65535):
                    assert check(wire(direction,win),prefix(reverse(direction))+record(t,scale,14-scale))==win<<(scale if direction==t else 14-scale)
        for _ in range(2000):
            direction=rng.choice([t,reverse(t)]);una=rng.randrange(M)
            span=rng.choice([0,1,7,M//2-1,M//2,M//2+1,rng.randrange(M)])
            front=rng.choice([0,span,span+1,rng.randrange(M)])
            ack=rng.choice([0,1,front,front+1,span,rng.randrange(M)])
            pp=wire(direction,rng.randrange(65536),una+ack)
            ss=prefix(reverse(direction),una,una+span,una+front)+record(t,rng.randrange(16),rng.randrange(16),rng.randrange(3),rng.choice([0,1,1]))
            check(pp,ss)
        variants=[
            (b"compare.eq(aw1_m,aw1_one)",b"compare.eq(aw1_m,aw1_m)",p,prefix(reverse(t))+record(t,2,3,1,0)),
            (b"compare.le(aw1_f,aw1_one)",b"compare.le(aw1_f,aw1_f)",p,prefix(reverse(t))+record(t,0,0,2,1)),
            (b"bool.and(aw1_bounds,aw1_disableok)",b"bool.and(aw1_bounds,aw1_bounds)",p,prefix(reverse(t))+record(t,2,3,0,1)),
            (b"direct_only(aw2_tp,aw2_reverse,aw2_ti)",b"direct_only(aw2_tp,aw2_reverse,aw2_tr)",p,st),
            (b"reverse_only(aw2_tp,aw2_reverse,aw2_tr)",b"reverse_only(aw2_tp,aw2_reverse,aw2_ti)",wire(reverse(t)),prefix(t)+x[2]),
            (b"bool.and(aw2_d1,aw2_d2)",b"bool.and(aw2_d2,aw2_d2)",p,put(st,73,bytes([st[73]^1]))),
            (b"compare.le(delta,delivered)",b"compare.le(delta,span)",wire(t,ack=6),st),
            (b"int.shl.checked(aw5_raw,aw5_shift)",b"int.shr.checked(aw5_raw,aw5_shift)",p,st),
        ]
        for i,(before,after,pp,ss) in enumerate(variants):
            assert src.count(before)==1
            g,_,_=build(tmp,c,src.replace(before,after),"mutant"+str(i))
            assert invoke(g,pp,ss,r)!=oracle(pp,ss,r),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,
          "stats":stats,"guard_probes":probes,"mutants_rejected":len(variants),"record_direction_windows":[128,256],
          "native_tx_to_rx_window":roundtrip,"read_only":True,"window_update_ordering":False,
          "actual_nic_rx":False,"live_connection_authority":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
