#!/usr/bin/env python3
"""Independently verify a bounded IPv6 SYN/SYN-ACK window-scale transcript."""
import argparse, json, pathlib, random, runpy, struct, tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_build_tuple.py"))
build,sha,COMPILER,BAD,invoke,guard,S=(a[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","S"))
M=1<<32
A=bytes.fromhex("20010db8000000000000000000000001")
B=A[:-1]+b"\x02"
def checksum(data):
    if len(data)&1:data+=b"\0"
    s=sum(int.from_bytes(data[i:i+2],"big") for i in range(0,len(data),2))
    while s>>16:s=(s&65535)+(s>>16)
    return (~s)&65535
def put(p,i,b):return p[:i]+b+p[i+len(b):]
def sign(p):
    p=put(p,56,b"\0\0")
    t=p[40:40+int.from_bytes(p[4:6],"big")]
    return put(p,56,struct.pack("!H",checksum(p[8:40]+struct.pack("!I3xB",len(t),6)+t)))
def pkt(src,dst,sp,dp,seq,ack,flags,opts=b"",data=b""):
    assert len(opts)%4==0 and len(opts)<=40
    t=struct.pack("!HHIIBBHHH",sp,dp,seq,ack,(5+len(opts)//4)<<4,flags,65535,0,0)+opts+data
    return sign(struct.pack("!IHBB",0x60000000,len(t),6,64)+src+dst+t)
def ws(n):return bytes((3,3,n,1)) if n is not None else b""
def parse(p,flags):
    if not 60<=len(p)<=100 or p[0]>>4!=6 or p[6]!=6:return None
    n=int.from_bytes(p[4:6],"big")
    if n+40!=len(p) or p[52]&15 or (p[52]>>4)*4!=n or n<20 or p[53]!=flags:return None
    if checksum(p[8:40]+struct.pack("!I3xB",n,6)+p[40:]):return None
    if any(not any(z) or z[0]==255 for z in (p[8:24],p[24:40])) or not all(struct.unpack("!HH",p[40:44])):return None
    known={2:{4},3:{3},4:{2},5:{10,18,26,34},8:{10}}
    opts=p[60:]; i=0; scale=255
    while i<len(opts):
        k=opts[i]
        if k==0:
            if any(opts[i:]):return None
            break
        if k==1:i+=1;continue
        if i+1>=len(opts):return None
        n=opts[i+1]
        if not 2<=n<=len(opts)-i or k in known and n not in known[k]:return None
        if k==3:
            if scale!=255:return None
            scale=min(opts[i+2],14)
        i+=n
    return scale
def oracle(p,q,s):
    x,y=parse(p,2),parse(q,18)
    if x is None or y is None:return BAD,q,s
    if p[8:24]!=q[24:40] or p[24:40]!=q[8:24] or p[40:42]!=q[42:44] or p[42:44]!=q[40:42]:return BAD,q,s
    if (int.from_bytes(p[44:48],"big")+1)%M!=int.from_bytes(q[48:52],"big"):return BAD,q,s
    if x==255 and y!=255:return BAD,q,s
    return (0 if 255 in (x,y) else 65536|(x<<8)|y),q,s
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_syn_scale.hepta").read_bytes()
    rng=random.Random(202612021521);stats={"accepted":0,"refused":0,"negotiated":0};probes=0
    sentinel=b"unused state sentinel"
    def pair(x,y,seq=0xffffffff):
        return pkt(A,B,1234,4321,seq,0,2,ws(x)),pkt(B,A,4321,1234,17,(seq+1)%M,18,ws(y))
    p,q=pair(7,4)
    with tempfile.TemporaryDirectory() as td:
        tmp=pathlib.Path(td);f,obj,txt=build(tmp,c,src,"synscale")
        def check(p,q):
            want=oracle(p,q,sentinel);got=invoke(f,p,q,sentinel)
            assert got==want,(got[0],want[0],p.hex(),q.hex())
            stats["refused" if got[0]==BAD else "accepted"]+=1
            if got[0]!=BAD and got[0]&65536:stats["negotiated"]+=1
            return got
        assert check(p,q)[0]==0x10704
        for x in range(256):
            for y in (None,0,1,14,15,255):
                check(*pair(x,y))
                check(*pair(y,x))
        for x in (None,0,14,255):
            for y in (None,0,14,255):
                for seq in (0,1,0x7fffffff,0x80000000,0xfffffffe,0xffffffff):
                    check(*pair(x,y,seq))
        cases=[(p,q),(p[:-1],q),(p,q[:-1]),(p+b"X",q),(p,q+b"X"),(b"",q),(p,b""),
               (p,put(q,56,bytes([q[56]^1]))),(put(p,57,bytes([p[57]^1])),q),
               (p,sign(put(q,48,struct.pack("!I",1)))),
               (sign(put(p,53,b"\x12")),q),(p,sign(put(q,53,b"\x02"))),
               (sign(put(p,52,bytes([p[52]|1]))),q),(p,sign(put(q,52,bytes([q[52]|1])))),
               pair(None,1),pair(0,None),pair(255,255),
               (pkt(A,B,1234,4321,0xffffffff,0,2,ws(7)+ws(8)),q),
               (p,pkt(B,A,4321,1234,17,0,18,ws(4)+ws(4))),
               (pkt(A,B,1234,4321,0xffffffff,0,2,b"\x03\x02\x07\x01"),q),
               (p,pkt(B,A,4321,1234,17,0,18,b"\0\x01\0\0")),
               (pkt(A,B,1234,4321,0xffffffff,0,2,ws(7),b"x"),q)]
        for badaddr in (bytes(16),b"\\xff"+A[1:]):
            cases.append((pkt(badaddr,B,1234,4321,0xffffffff,0,2,ws(7)),pkt(B,badaddr,4321,1234,17,0,18,ws(4))))
        cases.append((pkt(A,B,0,4321,0xffffffff,0,2,ws(7)),pkt(B,A,4321,0,17,0,18,ws(4))))
        for i in range(8,44):
            z=sign(put(q,i,bytes([q[i]^1])))
            assert oracle(p,z,sentinel)[0]==BAD
            cases.append((p,z))
        for pp,qq in cases:
            expected=check(pp,qq)
            for right in (False,True):
                guard(f,pp,qq,sentinel,expected,right);probes+=1
        for _ in range(1000):
            opts1=rng.choice([ws(rng.randrange(256)),rng.randbytes(rng.randrange(11)*4),b"\1"*40,ws(3)+b"\2\4\5\xb4"])
            opts2=rng.choice([ws(rng.randrange(256)),rng.randbytes(rng.randrange(11)*4),b"",ws(0)+b"\1"*36])
            seq=rng.randrange(M)
            check(pkt(A,B,1234,4321,seq,0,2,opts1),pkt(B,A,4321,1234,17,(seq+1)%M,18,opts2))
        # Each mutant is independently compiled and checked against a concrete re-signed packet.
        variants=[
          (b"compare.eq(ack_sequence,expected_sequence)",b"compare.eq(ack_sequence,ack_sequence)",0,p,sign(put(q,48,struct.pack("!I",1)))),
          (b"compare.eq(a_step,b_step)",b"compare.eq(a_step,a_step)",0,p,sign(put(q,43,bytes([q[43]^1])))),
          (b"compare.le(value32_value,max_value)",b"compare.le(value32_value,value32_value)",0,*pair(255,4)),
          (b"compare.le(value32_value,max_value)",b"compare.le(value32_value,value32_value)",1,*pair(4,255)),
          (b"compare.eq(ov_option,none_option)",b"compare.eq(ov_option,ov_option)",0,pkt(A,B,1234,4321,0xffffffff,0,2,ws(7)+ws(8)),q),
          (b"compare.eq(ov_option,none_option)",b"compare.eq(ov_option,ov_option)",1,p,pkt(B,A,4321,1234,17,0,18,ws(4)+ws(4))),
          (b"compare.eq(uv_value,uv_mask)",b"compare.eq(uv_value,uv_value)",0,put(p,56,bytes([p[56]^1])),q),
          (b"compare.eq(uv_value,uv_mask)",b"compare.eq(uv_value,uv_value)",1,p,put(q,56,bytes([q[56]^1]))),
        ]
        for i,(before,after,occurrence,pp,qq) in enumerate(variants):
            assert src.count(before)==(1 if i<2 else 2),(i,src.count(before))
            at=src.index(before)
            if occurrence:at=src.index(before,at+len(before))
            mutated=src[:at]+after+src[at+len(before):]
            g,_,_=build(tmp,c,mutated,"mutant"+str(i))
            assert invoke(g,pp,qq,sentinel)!=oracle(pp,qq,sentinel),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,
            "stats":stats,"guard_probes":probes,"mutants_rejected":len(variants),
            "syn_synack_reverse_tuple":True,"wrap_ack":True,"actual_nic_rx":False,
            "live_connection_authority":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
