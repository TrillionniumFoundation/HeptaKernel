#!/usr/bin/env python3
"""Native TCP payload serialization with independent packet and window oracle."""
import argparse,json,pathlib,random,runpy,struct,tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_build.py"))
build,sha,COMPILER,BAD,invoke,guard,request,checksum,valid_addr=(base[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","request","checksum","valid_addr"))
tcp=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_input.py"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_send_build.hepta"
M=1<<32
MAXWIN=65535<<14
def req(s,d,u,n,w,m,p,scale=0):
    return request(s,d,1234,4321,u,n,scale)+struct.pack("!II",w,m)+p
def oracle(q,o,r):
    if not 57<=len(q)<=65571 or len(o)<len(q)+4 or not 12<=len(r)<=65547:return BAD,o,r
    sp,dp,una,nxt,scale=struct.unpack_from("!HHIIB",q,32)
    if not (valid_addr(q[:16]) and valid_addr(q[16:32]) and sp and dp and scale<=14 and q[45:48]==bytes(3)):return BAD,o,r
    seq,free,used=struct.unpack_from("!III",r)
    wnd,mss=struct.unpack_from("!II",q,48)
    p=q[56:];n=len(p);span=(nxt-una)%M
    if span>=M//2 or free+used!=len(r)-12 or wnd>MAXWIN or mss>65515 or span+n>wnd or n>mss:return BAD,o,r
    length=20+n
    ip=struct.pack("!IHBB",0x60000000,length,6,64)+q[:32]
    seg=struct.pack("!HHIIBBHHH",sp,dp,nxt,seq,80,16,free>>scale,0,0)+p
    ck=checksum(q[:32]+struct.pack("!I3xB",length,6)+seg+bytes(n%2))
    seg=seg[:16]+struct.pack("!H",ck)+seg[18:]
    return 60+n,ip+seg+o[60+n:],r
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=SOURCE.read_bytes();parent=SOURCE.with_name("ipv6_tcp_ack_build.hepta").read_bytes()
    assert source.split(b"\n",1)[1].endswith(parent.split(b"\n",1)[1])
    rng=random.Random(202612012120);stats={"accepted":0,"refused":0}
    s=bytes.fromhex("20010db8000000000000000000000001");d=s[:-1]+b"\x02"
    q=req(s,d,0xfffffffe,2,9,5,b"abcde",1)
    r=struct.pack("!III",0xffffffff,5,3)+b"abcdefgh";o=b"!"*72
    def replace(a,off,v):return a[:off]+v+a[off+len(v):]
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,c,source,"sendbuild")
        parser,_,_=build(tmp,c,SOURCE.with_name("ipv6_tcp_input.hepta").read_bytes(),"parser")
        def check(a,b,z):
            want=oracle(a,b,z);got=invoke(f,a,b,z);assert got==want,(a[:56].hex(),len(a),len(b),len(z),got[0],want[0])
            stats["refused" if want[0]==BAD else "accepted"]+=1
            if want[0]!=BAD:
                wire=got[1][:want[0]];n=len(wire)-60
                assert checksum(wire[8:40]+struct.pack("!I3xB",20+n,6)+wire[40:]+bytes(n%2))==0
                assert tcp["call"](parser,wire)==(n<<16)|60
            return got
        for n in (0,1,2,3,5,31,255,256,1232,1460,4095,65515,65516):
            p=rng.randbytes(n)
            for span in (0,4,MAXWIN-1,M//2,M-1):
                for wnd in sorted({0,max(0,span+n-1),span+n,MAXWIN,MAXWIN+1}):
                    if wnd>=M:continue
                    for mss in sorted({max(0,n-1),n,65515}):
                        if n>4095 and (span!=0 or wnd not in (n,MAXWIN)):continue
                        check(req(s,d,0xfffffffe,(0xfffffffe+span)%M,wnd,mss,p),b"!"*(60+n+7),r)
        for _ in range(1200):
            n=rng.randrange(1,96);p=rng.randbytes(n);una=rng.randrange(M)
            span=rng.choice([rng.randrange(128),M//2,M-1])
            wnd=rng.choice([0,span,min(M-1,span+n),MAXWIN,rng.randrange(256)])
            mss=rng.choice([0,n-1,n,65515,65516])
            cap=rng.randrange(65);used=rng.randrange(cap+1)
            rr=struct.pack("!III",rng.randrange(M),cap-used,used)+rng.randbytes(cap)
            check(req(s,d,una,(una+span)%M,wnd,mss,p,rng.randrange(16)),rng.randbytes(60+n+rng.randrange(-1,4)),rr)
        cases=[(q,o,r),(q,o[:65],r),(q,o[:64],r),(q[:56],o,r),(q[:55],o,r),(q,o,r[:11]),(q,o,r+b"X"),
            (replace(q,0,bytes(16)),o,r),(replace(q,16,b"\xff"),o,r),(replace(q,32,bytes(2)),o,r),
            (replace(q,44,b"\x0f"),o,r),(replace(q,47,b"\x01"),o,r),
            (replace(q,48,struct.pack("!I",8)),o,r),(replace(q,48,struct.pack("!I",MAXWIN+1)),o,r),
            (replace(q,52,struct.pack("!I",4)),o,r),(replace(q,52,struct.pack("!I",65516)),o,r),
            (q,o,struct.pack("!III",1,0xffffffff,9)+b"abcdefgh")]
        for a,b,z in cases:
            want=check(a,b,z)
            for right in (False,True):guard(f,a,b,z,want,right)
        # Native serialize -> independent native peer receive append across wrap.
        append,_,_=build(tmp,c,SOURCE.with_name("ipv6_tcp_data_append.hepta").read_bytes(),"peerappend")
        tx=req(s,d,0xfffffffa,0xfffffffe,9,5,b"abcde")
        rx=struct.pack("!III",7,8,0)+b"!"*8
        wire=check(tx,o,rx)[1][:65]
        peer=struct.pack("!III",0xfffffffe,8,0)+b"?"*8
        ar=invoke(append,wire,struct.pack("!II",7,7),peer)
        assert ar==((5<<16)|60,struct.pack("!II",7,7),struct.pack("!III",3,3,5)+b"abcde???")
        maxp=bytes(range(256))*255+bytes(range(235))
        assert len(maxp)==65515
        mq=req(s,d,0,0,65515,65515,maxp)
        assert check(mq,b"!"*65576,r)[0]==65575
        # Force checksum zero by solving for a source port (nonzero).
        ck=struct.unpack_from("!H",oracle(q,o,r)[1],56)[0]
        old=struct.unpack_from("!H",q,32)[0];port=(old+ck)%65535 or 65535
        zeroq=replace(q,32,struct.pack("!H",port))
        assert check(zeroq,o,r)[1][56:58]==bytes(2)
        prefix,tail=source.split(b"fn ipv6_tcp_ack_build(",1)
        mutants=[
          (b"compare.le(need,xol)",b"compare.le(need,need)",q,o[:64],r,True),
          (b"compare.le(endflight,w64)",b"compare.le(endflight,endflight)",replace(q,48,struct.pack("!I",8)),o,r,False),
          (b"compare.le(n,mss)",b"compare.le(n,n)",replace(q,52,struct.pack("!I",4)),o,r,False),
          (b"compare.le(wnd,maxwnd)",b"compare.le(wnd,wnd)",replace(q,48,struct.pack("!I",MAXWIN+1)),o,r,False),
          (b"compare.le(mss,maxmss)",b"compare.le(mss,mss)",replace(q,52,struct.pack("!I",65516)),o,r,False),
          (b"int.add.wrap(f64,n64)",b"int.add.wrap(f64,f64)",replace(q,48,struct.pack("!I",8)),o,r,False),
          (b"int.mul.wrap(ob64,ofactor)",b"int.mul.wrap(ob64,ob64)",q,o,r,False),
          (b"buffer.store(bo2,dest2,byte2)",b"buffer.store(bo2,dest2,valzero)",q,o,r,False),
          (b"buffer.store(ho,at5,val5)",b"buffer.store(ho,at5,val4)",q,o,r,False),
          (b"compare.eq(total,cap)",b"compare.eq(total,total)",q,o,r+b"Z",False)]
        for i,(a,b,qr,oo,rr,guarded) in enumerate(mutants):
            assert prefix.count(a)==1
            mut=prefix.replace(a,b)
            if b"valzero" in b:mut=mut.replace(b"  _ = buffer.store(bo2,dest2,valzero)",b'  valzero:u8 = const() {"value":0}\n  _ = buffer.store(bo2,dest2,valzero)')
            g,_,_=build(tmp,c,mut+b"fn ipv6_tcp_ack_build("+tail,"mutant"+str(i))
            want=oracle(qr,oo,rr)
            if guarded:guard(g,qr,oo,rr,want,True,True)
            else:assert invoke(g,qr,oo,rr)!=want,i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":2*len(cases),"mutants_rejected":len(mutants),"native_payload_serialization":True,"native_peer_receive_wrap":True,"max_payload_bytes":65515,"zero_checksum_accepted":True,"send_snapshot_mutated":False,"actual_socket_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
