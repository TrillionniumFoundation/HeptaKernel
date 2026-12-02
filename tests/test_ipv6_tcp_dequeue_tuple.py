#!/usr/bin/env python3
"""Native tuple-bound dequeue; independent byte oracle and real append composition."""
import argparse,json,pathlib,random,runpy,struct,tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_data_append.py"))
t=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_tuple.py"))
build,sha,COMPILER,BAD,invoke,guard,packet=(base[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","packet"))
w,u,bind,reverse_tuple=(t[k] for k in ("w","u","bind","reverse_tuple"))
S=t["S"]
def oracle(q,out,r):
    if len(q)!=40 or not 48<=len(r)<=65583 or q[4:]!=r[-36:]:return BAD,out,r
    n=u(q,0);seq,free,used=struct.unpack_from("!III",r)
    if free+used!=len(r)-48 or n>min(used,len(out)):return BAD,out,r
    data=r[12:-36]
    return n,data[:n]+out[n:],struct.pack("!III",seq,free+n,used-n)+data[n:used]+bytes(n)+data[used:]+r[-36:]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_dequeue_tuple.hepta").read_bytes()
    parent=(S/"ipv6_tcp_receive_tuple.hepta").read_bytes()
    assert src.split(b"fn ipv6_tcp_receive_tuple(",1)[1]==parent.split(b"fn ipv6_tcp_receive_tuple(",1)[1]
    rng=random.Random(202612021128);stats={"accepted":0,"refused":0};probes=0
    with tempfile.TemporaryDirectory() as td:
        p=pathlib.Path(td);f,obj,txt=build(p,c,src,"dequeue_tuple")
        old,_,_=build(p,c,(S/"ipv6_tcp_receive_dequeue.hepta").read_bytes(),"old")
        append,_,_=build(p,c,parent,"append")
        def check(q,o,r):
            want=oracle(q,o,r);got=invoke(f,q,o,r)
            assert got==want,(got[0],want[0],len(q),len(o),len(r))
            stats["refused" if got[0]==BAD else "accepted"]+=1
            return want
        ident=rng.randbytes(36)
        r=struct.pack("!III",0xffffffff,3,5)+b"ABCDExyz"+ident;o=b"!!!!!!!!";q=w(2)+ident
        good=check(q,o,r);assert good[1]==b"AB!!!!!!" and good[2][12:-36]==b"CDE\0\0xyz"
        cases=[(q,o,r),(w(0)+ident,o,r),(w(5)+ident,o,r),(w(6)+ident,o,r),(q,o[:1],r),(q,o,r+b"Z"),(q,o,r[:47]),(q[:-1],o,r),(q+b"Z",o,r),(q,o,struct.pack("!III",1,0xffffffff,9)+b"abcdefgh"+ident)]
        for i in range(36):
            wrong=bytearray(q);wrong[4+i]^=1;wrong=bytes(wrong)
            assert check(wrong,o,r)==(BAD,o,r)
            assert check(w(0)+wrong[4:],o,r)==(BAD,o,r)
            assert invoke(old,wrong[:4],o,r[:-36])[0]==2
            cases.append((wrong,o,r))
        for cap in range(17):
            for used in range(cap+1):
                ident=rng.randbytes(36);r=struct.pack("!III",rng.randrange(1<<32),cap-used,used)+rng.randbytes(cap)+ident
                for n in range(cap+2):
                    for sz in (0,max(0,n-1),n,n+1):
                        check(w(n)+ident,rng.randbytes(sz),r)
        for _ in range(1500):
            cap=rng.randrange(128);used=rng.randrange(cap+1);n=rng.randrange(140);ident=rng.randbytes(36)
            free=rng.choice([cap-used,cap-used,0xffffffff]);r=struct.pack("!III",rng.randrange(1<<32),free,used)+rng.randbytes(cap)+ident
            check(w(n)+ident,rng.randbytes(rng.randrange(140)),r)
        for n in (0,1,32768,65535,65536):
            ident=rng.randbytes(36);r=struct.pack("!III",0xffffffff,0,65535)+rng.randbytes(65535)+ident
            x=check(w(n)+ident,bytes(65535),r);assert x[2][-36:]==ident
        for qr,oo,rr in cases:
            want=check(qr,oo,rr)
            for right in (False,True):guard(f,qr,oo,rr,want,right);probes+=1
        raw=packet(rng,0xfffffffe,7,16,5);ident=reverse_tuple(raw)
        send=ident+w(7)+w(7)+b"!"*25+w(7)
        empty=struct.pack("!III",0xfffffffe,5,0)+b"!!!!!"+ident
        ar=invoke(append,raw,send,empty);assert ar[0]!=BAD
        dr=check(w(3)+ident,b"---",ar[2]);assert dr[1]==raw[60:63] and struct.unpack_from("!III",dr[2])==(3,3,2)
        raw2=bind(packet(rng,3,7,16,3),ar[1]);ar2=invoke(append,raw2,ar[1],dr[2]);assert ar2[0]!=BAD
        dr2=check(w(5)+ident,b"-----",ar2[2]);assert dr2[1]==raw[63:65]+raw2[60:63] and dr2[2]==struct.pack("!III",6,5,0)+bytes(5)+ident
        qr,oo,rr=cases[0];wrong=bytearray(qr);wrong[-1]^=1
        prefix,tail=src.split(b"fn ipv6_tcp_receive_tuple(",1)
        mutations=[
            (b"branch bindmatch check(bindq,bindo,bindr,bindol,bindrl) refuse()",b"branch bindmatch check(bindq,bindo,bindr,bindol,bindrl) check(bindq,bindo,bindr,bindol,bindrl)",bytes(wrong),oo,rr),
            (b"compare.eq(total,cap)",b"compare.eq(total,total)",qr,oo,rr[:-37]+b"Z"+rr[-37:]),
            (b"int.add.wrap(pf,pn)",b"int.add.wrap(pf,pf)",qr,oo,rr),
            (b'clear:u8 = const() {"value":0}',b'clear:u8 = const() {"value":255}',qr,oo,rr),
        ]
        for i,(a,b,qr,oo,rr) in enumerate(mutations):
            assert prefix.count(a)==1
            g,_,_=build(p,c,prefix.replace(a,b)+b"fn ipv6_tcp_receive_tuple("+tail,"mutant"+str(i))
            assert invoke(g,qr,oo,rr)!=oracle(qr,oo,rr),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":probes,"mutants_rejected":len(mutations),"append_dequeue_steps":4,"footer_preserved":True,"foreign_zero_count_refused":True,"concurrent_transaction":False,"actual_socket_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
