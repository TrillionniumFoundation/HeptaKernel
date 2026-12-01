#!/usr/bin/env python3
"""Native FIFO dequeue under exclusive, stable, disjoint buffer ownership."""
import argparse,json,pathlib,random,runpy,struct,tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_data_append.py"))
build,sha,COMPILER,BAD,invoke,guard,packet=(base[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","packet"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_receive_dequeue.hepta"
def oracle(q,out,recv):
    if len(q)!=4 or not 12<=len(recv)<=65547:return BAD,out,recv
    n=int.from_bytes(q,"big");seq,free,used=struct.unpack_from("!III",recv)
    if free+used!=len(recv)-12 or n>min(used,len(out)):return BAD,out,recv
    data=recv[12:]
    return n,data[:n]+out[n:],struct.pack("!III",seq,free+n,used-n)+data[n:used]+bytes(n)+data[used:]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=SOURCE.read_bytes();parent=SOURCE.with_name("ipv6_tcp_data_append.hepta").read_bytes()
    assert source.split(b"\n",1)[1].endswith(parent.split(b"\n",1)[1])
    rng=random.Random(202612012322);stats={"accepted":0,"refused":0}
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,c,source,"dequeue")
        def check(q,o,r):
            want=oracle(q,o,r);got=invoke(f,q,o,r);assert got==want,(q.hex(),len(o),len(r),got[0],want[0])
            stats["refused" if want[0]==BAD else "accepted"]+=1
            return want
        for cap in range(17):
            for used in range(cap+1):
                r=struct.pack("!III",rng.randrange(1<<32),cap-used,used)+rng.randbytes(cap)
                for n in range(cap+2):
                    for sz in (0,max(0,n-1),n,n+1):
                        check(struct.pack("!I",n),rng.randbytes(sz),r)
        for _ in range(1500):
            cap=rng.randrange(128);used=rng.randrange(cap+1);n=rng.randrange(140)
            free=rng.choice([cap-used,cap-used,0xffffffff]);r=struct.pack("!III",rng.randrange(1<<32),free,used)+rng.randbytes(cap)
            check(struct.pack("!I",n),rng.randbytes(rng.randrange(140)),r)
        for n in (0,1,32768,65535,65536):
            check(struct.pack("!I",n),bytes(65535),struct.pack("!III",0xffffffff,0,65535)+rng.randbytes(65535))
        r=struct.pack("!III",0xffffffff,3,5)+b"ABCDExyz";o=b"!!!!!!!!"
        q=struct.pack("!I",2);good=oracle(q,o,r)
        cases=[(q,o,r),(bytes(4),o,r),(struct.pack("!I",5),o,r),(struct.pack("!I",6),o,r),(q,o[:1],r),(q,o,r+b"Z"),(q,o,r[:11]),(q[:3],o,r),(q+b"Z",o,r),(q,o,struct.pack("!III",1,0xffffffff,9)+b"abcdefgh")]
        for a,b,z in cases:
            want=check(a,b,z)
            for right in (False,True):guard(f,a,b,z,want,right)
        # Actual append -> dequeue -> append -> dequeue, including sequence wrap.
        append,_,_=build(tmp,c,parent,"parent")
        send=struct.pack("!II",7,7);empty=struct.pack("!III",0xfffffffe,5,0)+b"!!!!!"
        raw=packet(rng,0xfffffffe,7,16,5)
        ar=invoke(append,raw,send,empty);assert ar[0]!=BAD
        dr=invoke(f,struct.pack("!I",3),b"---",ar[2]);assert dr==oracle(struct.pack("!I",3),b"---",ar[2])
        assert dr[1]==raw[60:63] and struct.unpack_from("!III",dr[2])==(3,3,2)
        raw2=packet(rng,3,7,16,3);ar2=invoke(append,raw2,ar[1],dr[2]);assert ar2[0]!=BAD
        dr2=invoke(f,struct.pack("!I",5),b"-----",ar2[2]);assert dr2[1]==raw[63:65]+raw2[60:63] and dr2[2]==struct.pack("!III",6,5,0)+bytes(5)
        prefix,tail=source.split(b"fn ipv6_tcp_data_append",1)
        mutants=[
          (b"compare.eq(total,cap)",b"compare.eq(total,total)",q,o,r+b"Z",False),
          (b"compare.le(count,used)",b"compare.le(count,count)",struct.pack("!I",6),o,r,True),
          (b"compare.le(c64,destlen)",b"compare.le(c64,c64)",q,o[:1],r,True),
          (b"int.add.wrap(pf,pn)",b"int.add.wrap(pf,pf)",q,o,r,False),
          (b"int.sub.wrap(pu,pn)",b"int.sub.wrap(pu,pu)",q,o,r,False),
          (b"int.add.wrap(h,shift)",b"int.add.wrap(shift,shift)",q,o,r,False),
          (b'clear:u8 = const() {"value":0}',b'clear:u8 = const() {"value":255}',q,o,r,False)]
        for i,(a,b,qr,oo,rr,guarded) in enumerate(mutants):
            assert prefix.count(a)==1
            g,_,_=build(tmp,c,prefix.replace(a,b)+b"fn ipv6_tcp_data_append"+tail,"mutant"+str(i))
            want=oracle(qr,oo,rr)
            if guarded:guard(g,qr,oo,rr,want,True,True)
            else:assert invoke(g,qr,oo,rr)!=want,i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":2*len(cases),"mutants_rejected":len(mutants),"append_dequeue_steps":4,"caller_owned_fifo_dequeue":True,"atomic_concurrent_state_transition":False,"actual_socket_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
