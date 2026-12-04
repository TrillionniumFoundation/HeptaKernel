#!/usr/bin/env python3
"""Native transcript-bound, one-time initialization of a 48-byte negotiation record."""
import argparse,json,pathlib,random,runpy,struct,tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_syn_scale.py"))
build,sha,COMPILER,BAD,invoke,guard,S,pkt,ws,A,B,M,put,sign=(a[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","S","pkt","ws","A","B","M","put","sign"))
def oracle(p,q,s):
    if len(s)!=48 or any(s):return BAD,q,s
    r,_,_=a["oracle"](p,q,s)
    if r==BAD:return BAD,q,s
    ni=(int.from_bytes(p[44:48],"big")+1)%M
    nr=(int.from_bytes(q[44:48],"big")+1)%M
    record=p[8:44]+struct.pack("!II4B",ni,nr,(r>>8)&255,r&255,(r>>16)&255,1)
    return 48,q,record
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_syn_record.hepta").read_bytes()
    rng=random.Random(202612021527);stats={"accepted":0,"refused":0,"enabled":0};probes=0
    empty=bytes(48)
    def pair(x,y,seq=0xffffffff,rseq=0xffffffff):
        return pkt(A,B,1234,4321,seq,0,2,ws(x)),pkt(B,A,4321,1234,rseq,(seq+1)%M,18,ws(y))
    p,q=pair(7,4)
    with tempfile.TemporaryDirectory() as td:
        tmp=pathlib.Path(td);f,obj,txt=build(tmp,c,src,"record")
        neg,_,_=build(tmp,c,(S/"ipv6_tcp_syn_scale.hepta").read_bytes(),"negotiation")
        def check(p,q,s):
            want=oracle(p,q,s);got=invoke(f,p,q,s)
            assert got==want,(got[0],want[0],p.hex(),q.hex(),s.hex())
            stats["refused" if got[0]==BAD else "accepted"]+=1
            if got[0]!=BAD:
                assert got[2][-1]==1
                # Native scalar subject independently agrees with the record.
                prior=invoke(neg,p,q,s)[0]
                assert prior==((got[2][46]<<16)|(got[2][44]<<8)|got[2][45])
                stats["enabled"]+=got[2][46]
            return got
        r=check(p,q,empty)
        assert r[0]==48 and r[2]==p[8:44]+bytes(8)+b"\x07\x04\x01\x01"
        assert check(p,q,r[2])==(BAD,q,r[2])
        p2,q2=pair(0,0,17,19)
        assert check(p2,q2,r[2])==(BAD,q2,r[2])
        assert check(p2,q2,empty)[2][-4:]==b"\0\0\x01\x01"
        z,w=pair(0,None)
        assert check(z,w,empty)[2][-4:]==b"\0\0\0\x01"
        cases=[(p,q,empty),(p,q,bytes(47)),(p,q,bytes(49)),(p,q,b""),
          (p,q,r[2]),(p2,q2,r[2]),(p[:-1],q,empty),(p,q[:-1],empty),
          (p,put(q,56,bytes([q[56]^1])),empty),
          (put(p,56,bytes([p[56]^1])),q,empty),
          (p,sign(put(q,48,struct.pack("!I",1))),empty),
          (*pair(None,1),empty)]
        for i in range(48):
            state=put(empty,i,b"\x01")
            cases.append((p,q,state))
        for i in range(8,44):
            cases.append((p,sign(put(q,i,bytes([q[i]^1]))),empty))
        for pp,qq,ss in cases:
            expected=check(pp,qq,ss)
            for right in (False,True):
                guard(f,pp,qq,ss,expected,right);probes+=1
        for x in (None,0,1,14,15,255):
            for y in (None,0,1,14,15,255):
                for seq in (0,1,0x7fffffff,0xfffffffe,0xffffffff):
                    check(*pair(x,y,seq,(seq*3)%M),empty)
        for _ in range(1000):
            x=rng.choice([None,rng.randrange(256)])
            y=rng.choice([None,rng.randrange(256)])
            pp,qq=pair(x,y,rng.randrange(M),rng.randrange(M))
            ss=empty if rng.randrange(3) else put(empty,rng.randrange(48),b"\x80")
            check(pp,qq,ss)
        variants=[
          (b"compare.eq(value,z)",b"compare.eq(value,value)",p,q,r[2]),
          (b"branch valid materialize(tp,tq,ts,decision) reject()",b"branch valid materialize(tp,tq,ts,decision) materialize(tp,tq,ts,decision)",p,put(q,56,bytes([q[56]^1])),empty),
          (b'base:usize = const() {"value":8}',b'base:usize = const() {"value":9}',p,q,empty),
          (b"int.add.wrap(iseq,inc)",b"int.add.wrap(iseq,iseq)",p,q,empty),
          (b"int.add.wrap(rseq,inc)",b"int.add.wrap(rseq,rseq)",p,q,empty),
          (b"buffer.store(fs,ifield,iscale)",b"buffer.store(fs,ifield,rscale)",p,q,empty),
          (b'  marker:u8 = const() {"value":1}',b'  marker:u8 = const() {"value":0}',p,q,empty),
        ]
        for i,(before,after,pp,qq,ss) in enumerate(variants):
            assert src.count(before)==1,(i,src.count(before))
            g,_,_=build(tmp,c,src.replace(before,after),"mutant"+str(i))
            assert invoke(g,pp,qq,ss)!=oracle(pp,qq,ss),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,"stats":stats,
            "guard_probes":probes,"mutants_rejected":len(variants),"same_transcript_replay_refused":True,
            "different_transcript_reinit_refused":True,"native_scalar_crosscheck":True,"wrap_initial_sequences":True,
            "live_connection_authority":False,"concurrent_transaction":False,"actual_nic_rx":False,
            "linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
