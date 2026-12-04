#!/usr/bin/env python3
"""Independent receive FIFO and delivered-frontier oracle for bound TCP data."""
import argparse,json,pathlib,random,runpy,struct,tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_data_append.py"))
t=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_tuple.py"))
build,sha,COMPILER,BAD,packet,invoke,guard=(a[k] for k in ("build","sha","COMPILER","BAD","packet","invoke","guard"))
w,u,put,bind,reverse_tuple,resign=(t[k] for k in ("w","u","put","bind","reverse_tuple","resign"))
S=t["S"];M=1<<32
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_data_tuple.hepta").read_bytes()
    parent=(S/"ipv6_tcp_data_append.hepta").read_bytes()
    tuple_parent=(S/"ipv6_tcp_ack_tuple.hepta").read_bytes()
    assert src.split(b"fn tuple_equal(",1)[1]==tuple_parent.split(b"fn tuple_equal(",1)[1]
    rng=random.Random(202612020921);counts={"advance":0,"duplicate":0,"refused":0};probes=0
    def state(raw,una,nxt,front):
        return reverse_tuple(raw)+w(una)+w(nxt)+b"!"*25+w(front)
    def recv(seq,cap,used=0,free=None):
        return w(seq)+w(cap-used if free is None else free)+w(used)+rng.randbytes(cap)
    def oracle(raw,s,r,valid=True):
        if not valid or len(raw)<60 or not 73<=len(s)<=65648 or not 12<=len(r)<=65547:return BAD,s,r
        off=40+4*(raw[52]>>4);n=int.from_bytes(raw[4:6],"big")-(off-40)
        if raw[53] not in (16,24) or n<=0 or reverse_tuple(raw)!=s[:36]:return BAD,s,r
        seq,free,used=(u(r,i) for i in (0,4,8))
        una,nxt,front=(u(s,i) for i in (36,40,69));ack=u(raw,48)
        span=(nxt-una)%M;delivered=(front-una)%M;delta=(ack-una)%M
        if seq!=u(raw,44) or free+used!=len(r)-12 or n>free or span>=M//2 or delivered>span or delta>delivered:return BAD,s,r
        return (n<<16)|off,put(s,36,w(ack)),w(seq+n)+w(free-n)+w(used+n)+put(r[12:],used,raw[off:off+n])
    with tempfile.TemporaryDirectory() as tmp:
        p=pathlib.Path(tmp);f,obj,txt=build(p,c,src,"data_tuple")
        old,_,_=build(p,c,parent,"old_append")
        def check(raw,s,r,valid=True):
            want=oracle(raw,s,r,valid);got=invoke(f,raw,s,r)
            assert got==want,(got[0],want[0],raw[:60].hex(),s[:73].hex(),r[:12].hex())
            counts["refused" if got[0]==BAD else "duplicate" if got[1]==s else "advance"]+=1
            return want
        raw=packet(rng,M-1,3,24,3,b"\x01"*4);s=state(raw,M-2,6,3);r=recv(M-1,8,2)
        good=check(raw,s,r);assert good[0]==(3<<16)|64
        cases=[(raw,s,r,True)]
        for i in range(8,44):
            wrong=bytearray(raw);wrong[i]^=1;wrong=resign(wrong)
            assert invoke(old,wrong,s[36:44],r)[0]==good[0]
            check(wrong,s,r);cases.append((wrong,s,r,True))
        for i in range(36):check(raw,put(s,i,bytes([s[i]^1])),r)
        beyond=bind(packet(rng,M-1,6,24,3,b"\x01"*4),s)
        assert invoke(old,beyond,s[36:44],r)[0]==good[0]
        assert check(beyond,s,r)[0]==BAD;cases.append((beyond,s,r,True))
        for una in (0,1,M//2-1,M//2,M-2,M-1):
            for span in range(7):
                for delivered in range(9):
                    for delta in range(-1,9):
                        q=packet(rng,9,(una+delta)%M,16,2)
                        x=state(q,una,una+span,una+delivered)
                        check(q,x,recv(9,4,1))
        for _ in range(1800):
            una=rng.randrange(M);seq=rng.randrange(M);cap=rng.randrange(40);used=rng.randrange(cap+1)
            span=rng.choice([0,1,8,M//2-1,M//2,M-1,rng.randrange(M)])
            delivered=rng.choice([0,span,span+1,rng.randrange(M)])
            delta=rng.choice([-1,0,1,delivered,delivered+1,span,rng.randrange(M)])
            q=packet(rng,(seq+rng.choice([0,0,1,-1]))%M,(una+delta)%M,rng.choice([16,24,17,0]),rng.randrange(42),b"\x01"*4)
            x=state(q,una,una+span,una+delivered)
            check(q,x,recv(seq,cap,used))
            i=rng.randrange(36);check(q,put(x,i,bytes([x[i]^1])),recv(seq,cap,used))
        for n in (0,35,72,73,74,65648,65649):
            x=(s+b"x"*max(0,n-73))[:n];check(raw,x,r)
        for x in (r[:11],r+b"Z",recv(M-1,8,2,0xffffffff)):
            check(raw,s,x);cases.append((raw,s,x,True))
        corrupt=bytearray(raw);corrupt[56]^=1
        cases.extend([(bytes(corrupt),s,r,False),(raw[:-1],s,r,False),(raw,s[:72],r,True)])
        for q,x,y,valid in cases:
            want=check(q,x,y,valid)
            for right in (False,True):guard(f,q,x,y,want,right);probes+=1
        # Actual returned state feeds a second append across receive wrap.
        _,s1,r1=good
        assert check(raw,s1,r1)[0]==BAD
        q=bind(packet(rng,2,3,16,3),s1)
        _,s2,r2=check(q,s1,r1)
        assert (u(r2,0),u(r2,4),u(r2,8))==(5,0,8)
        assert check(bind(packet(rng,5,3,16,1),s2),s2,r2)[0]==BAD
        # Each independently compiled bypass must accept a rejected input.
        mutations=[
            (b"bool.and(tlocal,tremote)",b"bool.and(tremote,tremote)",24),
            (b"bool.and(tlocal,tremote)",b"bool.and(tlocal,tlocal)",8),
            (b"bool.and(tlport,trport)",b"bool.and(trport,trport)",42),
            (b"bool.and(tlport,trport)",b"bool.and(tlport,tlport)",40),
            (b"compare.le(delta,delivered)",b"compare.le(delta,span)",None),
            (b"compare.le(delivered,span)",b"compare.le(delivered,delivered)",-1),
        ]
        for i,(before,after,at) in enumerate(mutations):
            assert src.count(before)==1
            g,_,_=build(p,c,src.replace(before,after),"mutant"+str(i))
            if at is None:q,x=beyond,s
            elif at==-1:q,x=raw,put(s,69,w(7))
            else:
                q=bytearray(raw);q[at]^=1;q=resign(q);x=s
            assert invoke(f,q,x,r)==(BAD,x,r)
            assert invoke(g,q,x,r)[0]==good[0]
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,"stats":counts,"guard_probes":probes,"mutants_rejected":len(mutations),"parent_cross_tuple_data_reproduced":True,"parent_ack_beyond_frontier_reproduced":True,"two_append_wrap":True,"concurrent_transaction":False,"actual_nic_rx":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
