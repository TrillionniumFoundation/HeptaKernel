#!/usr/bin/env python3
"""Native receive FIFO tuple binding; independent byte-level oracle."""
import argparse,json,pathlib,random,runpy,tempfile
a=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_data_append.py"))
t=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_tuple.py"))
build,sha,COMPILER,BAD,packet,invoke,guard=(a[k] for k in ("build","sha","COMPILER","BAD","packet","invoke","guard"))
w,u,put,bind,reverse_tuple,resign=(t[k] for k in ("w","u","put","bind","reverse_tuple","resign"))
S=t["S"]; M=1<<32
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    src=(S/"ipv6_tcp_receive_tuple.hepta").read_bytes()
    parent=(S/"ipv6_tcp_data_tuple.hepta").read_bytes()
    assert src.split(b"fn tuple_equal(",1)[1]==parent.split(b"fn tuple_equal(",1)[1]
    rng=random.Random(202612021022);counts={"advance":0,"duplicate":0,"refused":0};probes=0
    def state(raw,una,nxt,front):
        return reverse_tuple(raw)+w(una)+w(nxt)+b"!"*25+w(front)
    def recv(raw,seq,cap,used=0,free=None):
        return w(seq)+w(cap-used if free is None else free)+w(used)+rng.randbytes(cap)+reverse_tuple(raw)
    def oracle(raw,s,r,valid=True):
        if not valid or len(raw)<60 or not 73<=len(s)<=65648 or not 48<=len(r)<=65583:return BAD,s,r
        off=40+4*(raw[52]>>4);n=int.from_bytes(raw[4:6],"big")-(off-40)
        if raw[53] not in (16,24) or n<=0 or reverse_tuple(raw)!=s[:36] or reverse_tuple(raw)!=r[-36:]:return BAD,s,r
        seq,free,used=(u(r,i) for i in (0,4,8))
        una,nxt,front=(u(s,i) for i in (36,40,69));ack=u(raw,48)
        span=(nxt-una)%M;delivered=(front-una)%M;delta=(ack-una)%M
        if seq!=u(raw,44) or free+used!=len(r)-48 or n>free or span>=M//2 or delivered>span or delta>delivered:return BAD,s,r
        return (n<<16)|off,put(s,36,w(ack)),w(seq+n)+w(free-n)+w(used+n)+put(r[12:-36],used,raw[off:off+n])+r[-36:]
    with tempfile.TemporaryDirectory() as tmp:
        p=pathlib.Path(tmp);f,obj,txt=build(p,c,src,"receive_tuple")
        old,_,_=build(p,c,parent,"old_data")
        def check(raw,s,r,valid=True):
            want=oracle(raw,s,r,valid);got=invoke(f,raw,s,r)
            assert got==want,(got[0],want[0],len(r),raw[:60].hex(),s[:73].hex(),r[:12].hex())
            counts["refused" if got[0]==BAD else "duplicate" if got[1]==s else "advance"]+=1
            return want
        raw=packet(rng,M-1,3,24,3,b"\x01"*4);s=state(raw,M-2,6,3);r=recv(raw,M-1,8,2)
        good=check(raw,s,r);assert good[0]==(3<<16)|64
        cases=[(raw,s,r,True)]
        for i in range(36):
            wrong=put(r,len(r)-36+i,bytes([r[-36+i]^1]))
            # Old ABI has no independent receive tuple, so this foreign FIFO is admitted.
            assert invoke(old,raw,s,wrong[:-36])[0]==good[0]
            assert check(raw,s,wrong)[0]==BAD;cases.append((raw,s,wrong,True))
        # Real different connection with matching sequence/capacity, not just corrupt metadata.
        other=bytearray(raw);other[8]^=1;other=resign(other)
        foreign=recv(other,M-1,8,2)
        assert invoke(old,raw,s,foreign[:-36])[0]==good[0]
        assert check(raw,s,foreign)[0]==BAD
        for i in range(36):check(raw,put(s,i,bytes([s[i]^1])),r)
        for una in (0,1,M//2-1,M//2,M-2,M-1):
            for span in range(7):
                for delivered in range(9):
                    for delta in range(-1,9):
                        q=packet(rng,9,(una+delta)%M,16,2)
                        x=state(q,una,una+span,una+delivered)
                        check(q,x,recv(q,9,4,1))
        for _ in range(1800):
            una=rng.randrange(M);seq=rng.randrange(M);cap=rng.randrange(40);used=rng.randrange(cap+1)
            span=rng.choice([0,1,8,M//2-1,M//2,M-1,rng.randrange(M)])
            delivered=rng.choice([0,span,span+1,rng.randrange(M)])
            delta=rng.choice([-1,0,1,delivered,delivered+1,span,rng.randrange(M)])
            q=packet(rng,(seq+rng.choice([0,0,1,-1]))%M,(una+delta)%M,rng.choice([16,24,17,0]),rng.randrange(42),b"\x01"*4)
            x=state(q,una,una+span,una+delivered); y=recv(q,seq,cap,used)
            check(q,x,y)
            i=rng.randrange(36);check(q,x,put(y,len(y)-36+i,bytes([y[-36+i]^1])))
        # Footer is outside the capacity; full FIFO cannot consume even one tuple byte.
        q=bind(packet(rng,9,3,16,1),s)
        full=recv(q,9,8,8); assert check(q,s,full)[0]==BAD
        cases.extend([(q,s,full,True),(raw,s,r[:-36],True),(raw,s,r[:47],True),(raw,s,r+b"X",True)])
        for n in (0,11,12,35,47,48,49,65583,65584):
            x=(r+b"x"*max(0,n-len(r)))[:n];check(raw,s,x)
        for x in (recv(raw,M-1,8,2,0xffffffff),recv(raw,M-1,8,2,42)):
            check(raw,s,x);cases.append((raw,s,x,True))
        # Largest supported FIFO extent, filling the final payload byte immediately before footer.
        large=recv(raw,M-1,65535,65532)
        z=check(raw,s,large);assert z[0]==good[0] and z[2][-36:]==large[-36:]
        corrupt=bytearray(raw);corrupt[56]^=1
        cases.extend([(bytes(corrupt),s,r,False),(raw[:-1],s,r,False),(raw,s[:72],r,True)])
        for q,x,y,valid in cases:
            want=check(q,x,y,valid)
            for right in (False,True):guard(f,q,x,y,want,right);probes+=1
        _,s1,r1=good
        assert check(raw,s1,r1)[0]==BAD
        q=bind(packet(rng,2,3,16,3),s1)
        _,s2,r2=check(q,s1,r1)
        assert (u(r2,0),u(r2,4),u(r2,8))==(5,0,8) and r2[-36:]==r[-36:]
        mutations=[
            (b"bool.and(rlocal,rremote)",b"bool.and(rremote,rremote)",0),
            (b"bool.and(rlocal,rremote)",b"bool.and(rlocal,rlocal)",16),
            (b"bool.and(rlport,rrport)",b"bool.and(rrport,rrport)",32),
            (b"bool.and(rlport,rrport)",b"bool.and(rlport,rlport)",34),
        ]
        for i,(before,after,at) in enumerate(mutations):
            assert src.count(before)==1
            g,_,_=build(p,c,src.replace(before,after),"mutant"+str(i))
            y=put(r,len(r)-36+at,bytes([r[-36+at]^1]))
            assert invoke(f,raw,s,y)==(BAD,s,y)
            assert invoke(g,raw,s,y)[0]==good[0]
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(src),"object_sha":obj,"text_sha":txt,"stats":counts,"guard_probes":probes,"mutants_rejected":len(mutations),"parent_foreign_fifo_admitted":True,"two_append_wrap":True,"maximum_capacity_footer_preserved":True,"concurrent_transaction":False,"actual_nic_rx":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
