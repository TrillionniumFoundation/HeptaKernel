#!/usr/bin/env python3
"""Native ACK serialization bound to independent receive FIFO footer."""
import argparse,json,pathlib,random,runpy,struct,tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_build.py"))
t=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_tuple.py"))
build,sha,COMPILER,BAD,invoke,guard,packet,request,checksum=(a[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","packet","request","checksum"))
w,u,bind,reverse_tuple=(t[k] for k in ("w","u","bind","reverse_tuple"))
S=t["S"]; M=1<<32
def oracle(q,o,r):
    if len(q)!=48 or not 48<=len(r)<=65583 or q[:36]!=r[-36:]:return BAD,o,r
    result,output,_=a["oracle"](q,o,r[:-36])
    return result,output,r
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_ack_build_tuple.hepta").read_bytes()
    oldsrc=(S/"ipv6_tcp_ack_build.hepta").read_bytes()
    rng=random.Random(202612021226);stats={"accepted":0,"refused":0};probes=0
    with tempfile.TemporaryDirectory() as td:
        p=pathlib.Path(td);f,obj,txt=build(p,c,src,"ack_tuple")
        old,_,_=build(p,c,oldsrc,"old")
        append,_,_=build(p,c,(S/"ipv6_tcp_receive_tuple.hepta").read_bytes(),"append")
        dequeue,_,_=build(p,c,(S/"ipv6_tcp_dequeue_tuple.hepta").read_bytes(),"dequeue")
        def check(q,o,r):
            want=oracle(q,o,r);got=invoke(f,q,o,r)
            assert got==want,(got[0],want[0],len(q),len(o),len(r))
            stats["refused" if got[0]==BAD else "accepted"]+=1
            if got[0]!=BAD:
                wire=got[1][:60]
                assert checksum(wire[8:40]+struct.pack("!I3xB",20,6)+wire[40:])==0
            return want
        s=bytes.fromhex("20010db8000000000000000000000001");d=s[:-1]+b"\x02"
        q=request(s,d,1234,4321,0xfffffffe,2,0);ident=q[:36]
        r=struct.pack("!III",0xffffffff,5,3)+b"abcdefgh"+ident;o=b"!"*72
        good=check(q,o,r);assert good[0]==60
        cases=[(q,o,r),(q,o[:59],r),(q[:-1],o,r),(q+b"X",o,r),(q,o,r[:47]),(q,o,r[:-36]),(q,o,r[:-36]+b"Z"+ident)]
        for i in range(36):
            badr=bytearray(r);badr[-36+i]^=1;badr=bytes(badr)
            assert check(q,o,badr)==(BAD,o,badr)
            assert invoke(old,q,o,badr[:-36])[0]==60
            badq=bytearray(q);badq[i]^=1
            assert check(bytes(badq),o,r)==(BAD,o,r)
            cases.append((q,o,badr))
        for cap in (0,1,2,15,16,17,255,256,4095,4096,65535):
            for used in sorted({0,cap//2,cap}):
                rr=struct.pack("!III",rng.randrange(M),cap-used,used)+rng.randbytes(cap)+ident
                for scale in range(16):
                    for span in (0,1,M//2-1,M//2,M//2+1):
                        check(request(s,d,1234,4321,0xfffffffe,(0xfffffffe+span)%M,scale),o,rr)
        for _ in range(1000):
            s0=rng.randbytes(16);d0=rng.randbytes(16);u0=rng.randrange(M)
            aa=request(s0,d0,rng.randrange(65536),rng.randrange(65536),u0,(u0+rng.randrange(M))%M,rng.randrange(16))
            cap=rng.randrange(64);used=rng.randrange(cap+1)
            rr=struct.pack("!III",rng.randrange(M),rng.choice([cap-used,cap-used,0xffffffff]),used)+rng.randbytes(cap)+aa[:36]
            check(aa,rng.randbytes(rng.randrange(55,75)),rr)
        for qr,oo,rr in cases:
            want=check(qr,oo,rr)
            for right in (False,True):guard(f,qr,oo,rr,want,right);probes+=1
        # Append and dequeue on the exact same tuple; native ACK reads next and free.
        raw=packet(rng,0xfffffffe,7,16,5);ident2=reverse_tuple(raw)
        send=ident2+w(7)+w(7)+b"!"*25+w(7)
        empty=struct.pack("!III",0xfffffffe,8,0)+b"!"*8+ident2
        aq=ident2+w(7)+w(7)+b"\x01\0\0\0"
        pre=check(aq,o,empty)
        ar=invoke(append,raw,send,empty);assert ar[0]!=BAD
        mid=check(aq,o,ar[2])
        dr=invoke(dequeue,w(3)+ident2,b"---",ar[2]);assert dr[0]==3
        post=check(aq,o,dr[2])
        assert [x[0] for x in (pre,mid,post)]==[60]*3
        assert [(u(x[1],48),int.from_bytes(x[1][54:56],"big")) for x in (pre,mid,post)]==[(0xfffffffe,4),(3,1),(3,3)]
        b=bytearray(r);b[-1]^=1;b=bytes(b)
        variants=[(b"branch matched build_ack(bq,bo,br) refuse()",b"branch matched build_ack(bq,bo,br) build_ack(bq,bo,br)",q,o,b),
                  (b'  h:u64 = const() {"value":48}',b'  h:u64 = const() {"value":12}',q,o,r)]
        for i,(before,after,qr,oo,rr) in enumerate(variants):
            assert src.count(before)==1
            g,_,_=build(p,c,src.replace(before,after),"mutant"+str(i))
            assert invoke(g,qr,oo,rr)!=oracle(qr,oo,rr),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":probes,"mutants_rejected":len(variants),"foreign_fifo_refused":True,"native_append_dequeue_ack_views":3,"concurrent_transaction":False,"actual_socket_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
