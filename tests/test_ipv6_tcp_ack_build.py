#!/usr/bin/env python3
"""Bounded pure IPv6 TCP ACK serialization: byte oracle and guarded native calls."""
import argparse,json,pathlib,random,runpy,struct,tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_data_append.py"))
build,sha,COMPILER,BAD,invoke,guard,packet=(base[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","packet"))
tcp=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_input.py"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_ack_build.hepta"
M=1<<32
def checksum(data):
    total=sum(struct.unpack("!%dH"%(len(data)//2),data))
    while total>>16:total=(total&65535)+(total>>16)
    return total^65535
def request(src,dst,sport,dport,una,nxt,scale):
    return src+dst+struct.pack("!HHIIB3x",sport,dport,una,nxt,scale)
def valid_addr(a):return any(a) and a[0]!=255
def oracle(q,o,r):
    if len(q)!=48 or len(o)<60 or not 12<=len(r)<=65547:return BAD,o,r
    sp,dp,una,nxt,scale=struct.unpack_from("!HHIIB",q,32)
    if not (valid_addr(q[:16]) and valid_addr(q[16:32]) and sp and dp and scale<=14 and q[45:]==bytes(3)):return BAD,o,r
    seq,free,used=struct.unpack_from("!III",r)
    if (nxt-una)%M>=M//2 or free+used!=len(r)-12:return BAD,o,r
    ip=struct.pack("!IHBB",0x60000000,20,6,64)+q[:32]
    seg=struct.pack("!HHIIBBHHH",sp,dp,nxt,seq,80,16,free>>scale,0,0)
    ck=checksum(q[:32]+struct.pack("!I3xB",20,6)+seg)
    seg=seg[:16]+struct.pack("!H",ck)+seg[18:]
    return 60,ip+seg+o[60:],r
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=SOURCE.read_bytes();parent=SOURCE.with_name("ipv6_tcp_receive_dequeue.hepta").read_bytes()
    assert source.split(b"\n",1)[1].endswith(parent.split(b"\n",1)[1])
    rng=random.Random(202612011922);stats={"accepted":0,"refused":0}
    src=bytes.fromhex("20010db8000000000000000000000001");dst=src[:-1]+b"\x02"
    q=request(src,dst,1234,4321,0xfffffffe,2,0)
    r=struct.pack("!III",0xffffffff,5,3)+b"abcdefgh";o=b"!"*72
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,c,source,"ackbuild")
        parser,_,_=build(tmp,c,SOURCE.with_name("ipv6_tcp_input.hepta").read_bytes(),"parser")
        def check(a,b,z):
            want=oracle(a,b,z);got=invoke(f,a,b,z);assert got==want,(a.hex(),len(b),len(z),got[0],want[0])
            stats["refused" if want[0]==BAD else "accepted"]+=1
            if want[0]!=BAD:
                wire=got[1][:60]
                assert checksum(wire[8:40]+struct.pack("!I3xB",20,6)+wire[40:])==0
                assert tcp["call"](parser,wire)==60
            return got
        for cap in (0,1,2,3,15,16,17,255,256,257,4095,4096,65535):
            for used in sorted({0,cap//2,cap}):
                rr=struct.pack("!III",rng.randrange(M),cap-used,used)+rng.randbytes(cap)
                for scale in range(16):
                    for span in (0,1,2**31-1,2**31,2**31+1):
                        aa=request(src,dst,1234,4321,0xfffffffe,(0xfffffffe+span)%M,scale)
                        check(aa,o,rr)
        for _ in range(1500):
            s=rng.randbytes(16);d=rng.randbytes(16);u=rng.randrange(M)
            n=(u+rng.choice([rng.randrange(M//2),rng.randrange(M)]))%M
            aa=request(s,d,rng.randrange(65536),rng.randrange(65536),u,n,rng.randrange(16))
            cap=rng.randrange(65);used=rng.randrange(cap+1)
            free=rng.choice([cap-used,cap-used,0xffffffff])
            rr=struct.pack("!III",rng.randrange(M),free,used)+rng.randbytes(cap)
            check(aa,rng.randbytes(rng.randrange(55,75)),rr)
        def replace(a,offset,v):return a[:offset]+v+a[offset+len(v):]
        cases=[(q,o,r),(q,o[:60],r),(q,o[:59],r),(q[:47],o,r),(q+b"X",o,r),(q,o,r[:11]),(q,o,r+b"X"),
          (replace(q,0,bytes(16)),o,r),(replace(q,16,bytes(16)),o,r),(replace(q,0,b"\xff"),o,r),(replace(q,16,b"\xff"),o,r),
          (replace(q,32,bytes(2)),o,r),(replace(q,34,bytes(2)),o,r),(replace(q,44,b"\x0f"),o,r),(replace(q,45,b"\x01"),o,r),
          (replace(q,46,b"\x01"),o,r),(replace(q,47,b"\x01"),o,r),(q,o,struct.pack("!III",1,0xffffffff,9)+b"abcdefgh"),
          (replace(q,40,struct.pack("!I",0x7ffffffe)),o,r)]
        for a,b,z in cases:
            want=check(a,b,z)
            for right in (False,True):guard(f,a,b,z,want,right)
        # A valid TCP checksum of zero is not rewritten to ffff.
        zz=oracle(q,o,r)[1]; ck=struct.unpack_from("!H",zz,56)[0]
        old=struct.unpack_from("!H",q,32)[0];p=(old+ck)%65535 or 65535
        qzero=replace(q,32,struct.pack("!H",p))
        assert oracle(qzero,o,r)[1][56:58]==bytes(2)
        assert check(qzero,o,r)[1][56:58]==bytes(2)
        # Real native append and dequeue change the serialized ACK/window.
        append,_,_=build(tmp,c,SOURCE.with_name("ipv6_tcp_data_append.hepta").read_bytes(),"append")
        dequeue,_,_=build(tmp,c,parent,"dequeue")
        empty=struct.pack("!III",0xfffffffe,8,0)+b"!"*8
        ar=invoke(append,packet(rng,0xfffffffe,7,16,5),struct.pack("!II",7,7),empty);assert ar[0]!=BAD
        aq=request(src,dst,1234,4321,7,7,1)
        pre=check(aq,o,empty)[1];mid=check(aq,o,ar[2])[1]
        dr=invoke(dequeue,struct.pack("!I",3),b"---",ar[2]);assert dr[0]==3
        post=check(aq,o,dr[2])[1]
        assert [(struct.unpack_from("!I",x,48)[0],struct.unpack_from("!H",x,54)[0]) for x in (pre,mid,post)]==[(0xfffffffe,4),(3,1),(3,3)]
        prefix,tail=source.split(b"fn ipv6_tcp_receive_dequeue",1)
        mutants=[
          (b"compare.le(outsize,ol)",b"compare.le(outsize,outsize)",q,o[:59],r,True),
          (b"compare.eq(total,cap)",b"compare.eq(total,total)",q,o,r+b"Z",False),
          (b"compare.lt(flight,half)",b"compare.le(flight,half)",replace(q,40,struct.pack("!I",0x7ffffffe)),o,r,False),
          (b"compare.eq(bits,z8)",b"compare.eq(bits,bits)",replace(q,47,b"\x01"),o,r,False),
          (b"compare.le(scale,maxscale)",b"compare.le(scale,scale)",replace(q,44,b"\x0f"),o,r,False),
          (b"int.shr.checked(pf,sh)",b"int.shr.checked(pf,pf)",replace(q,44,b"\x01"),o,r,False),
          (b"call(ho,pos48,ha)",b"call(ho,pos48,hn)",q,o,r,False),
          (b'initial:u64 = const() {"value":26}',b'initial:u64 = const() {"value":20}',q,o,r,False),
          (b"compare.ne(first,multi)",b"compare.eq(first,first)",replace(q,0,b"\xff"),o,r,False)]
        for i,(a,b,qr,oo,rr,guarded) in enumerate(mutants):
            assert prefix.count(a)==1
            g,_,_=build(tmp,c,prefix.replace(a,b)+b"fn ipv6_tcp_receive_dequeue"+tail,"mutant"+str(i))
            want=oracle(qr,oo,rr)
            if guarded:guard(g,qr,oo,rr,want,True,True)
            else:assert invoke(g,qr,oo,rr)!=want,i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":2*len(cases),"mutants_rejected":len(mutants),"zero_checksum_accepted":True,"native_append_dequeue_ack_views":3,"native_outgoing_ack_serialization":True,"window_policy_proved":False,"actual_socket_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
