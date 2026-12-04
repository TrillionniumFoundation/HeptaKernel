#!/usr/bin/env python3
"""Exact-tail cancellation before device handoff; not completion or concurrent release."""
import argparse,json,pathlib,random,runpy,struct,tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_send_enqueue.py"))
build,sha,COMPILER,BAD,invoke,guard,req,checksum,valid_addr,state,slot,put,repair=(base[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","req","checksum","valid_addr","state","slot","put","repair"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_send_cancel.hepta"
M=1<<32
S,D=base["S"],base["D"]
def oracle(w,s,q):
    bad=(BAD,s,q)
    if len(s)!=52 or not 61<=len(w)<=65575 or not len(w)+4<=len(q)<=65579:return bad
    n=len(w)-60
    if w[0]>>4!=6 or w[6]!=6 or struct.unpack_from("!H",w,4)[0]!=20+n or w[52:54]!=b"\x50\x10":return bad
    if not valid_addr(w[8:24]) or not valid_addr(w[24:40]) or not all(struct.unpack_from("!HH",w,40)):return bad
    if checksum(w[8:40]+struct.pack("!I3xB",20+n,6)+w[40:]+bytes(n%2))!=0:return bad
    if s[:36]!=w[8:44] or struct.unpack_from("!I",q)[0]!=len(w) or q[4:4+len(w)]!=w:return bad
    seq=struct.unpack_from("!I",w,44)[0]
    una,nxt,_,_=struct.unpack_from("!IIII",s,36)
    if nxt!=(seq+n)%M or (seq-una)%M+n>=M//2:return bad
    return len(w),put(s,40,struct.pack("!I",seq)),put(q,0,bytes(4))
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=SOURCE.read_bytes();parent=SOURCE.with_name("ipv6_tcp_send_enqueue.hepta").read_bytes()
    assert source.split(b"\n",1)[1].endswith(parent.split(b"\n",1)[1])
    rng=random.Random(202612012324);stats={"accepted":0,"refused":0}
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,c,source,"cancel")
        enqueue,_,_=build(tmp,c,parent,"enqueue")
        serializer,_,_=build(tmp,c,SOURCE.with_name("ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def wire(seq,p):
            r=struct.pack("!III",7,8,0)+b"?"*8
            got=invoke(serializer,req(S,D,seq,seq,len(p),len(p),p),b"!"*(60+len(p)),r)
            assert got[0]==60+len(p);return got[1]
        def occupied(w,extra=0):return struct.pack("!I",len(w))+w+b"!"*extra
        def check(w,s,q):
            want=oracle(w,s,q);got=invoke(f,w,s,q)
            assert got==want,(len(w),s.hex(),len(q),got[0],want[0])
            stats["refused" if want[0]==BAD else "accepted"]+=1
            return got
        for n in (1,2,3,5,31,255,1232,1460,4095,65515):
            for seq in (0,1,0x7fffffff,0xfffffffe,0xffffffff):
                w=wire(seq,rng.randbytes(n))
                for span in (0,1,4,M//2-n-1,M//2-n,M//2,M-1):
                    for tail in (0,1,-1):
                        if n>4095 and tail:continue
                        s=state((seq-span)%M,(seq+n+tail)%M,0,0)
                        check(w,s,occupied(w,min(7,65575-len(w))))
        for _ in range(1000):
            n=rng.randrange(1,100);seq=rng.randrange(M);w=wire(seq,rng.randbytes(n))
            span=rng.choice([0,1,M//2-n-1,M//2-n,M-1,rng.randrange(M)])
            s=state((seq-span)%M,(seq+n+rng.choice([0,0,1,-1]))%M,rng.randrange(M),rng.randrange(M))
            q=occupied(w,rng.randrange(8))
            if rng.randrange(4)==0:q=put(q,rng.randrange(4,len(w)+4),b"\xff")
            if rng.randrange(4)==0:q=put(q,0,struct.pack("!I",rng.choice([0,1,len(w)+1,0xffffffff])))
            check(w,s,q)
        w=wire(0xfffffffe,b"abcde");initial=state(0xfffffffa,0xfffffffe,9,5);empty=slot(len(w)+8)
        staged=invoke(enqueue,w,initial,empty)
        assert staged==base["oracle"](w,initial,empty) and staged[0]==65
        s,q=staged[1:]
        cancelled=check(w,s,q)
        assert cancelled[0]==65 and cancelled[1]==initial and cancelled[2][:4]==bytes(4)
        assert cancelled[2][4:]==q[4:]
        assert check(w,*cancelled[1:])[0]==BAD
        assert invoke(enqueue,w,*cancelled[1:])==staged
        # Shrunk window/MSS does not make an unsent tail irrevocable. ACK up to
        # the first reserved byte is safe; ACK beyond it is not.
        shrunk=state(0xfffffffe,3,0,0)
        assert check(w,shrunk,q)[0]==65
        assert check(w,state(0xffffffff,3,9,5),q)[0]==BAD
        different=wire(0xfffffffe,b"abcdf")
        cases=[(w,s,q),(w,shrunk,q),(w,s,q[:len(w)+3]),(w,s,put(q,0,bytes(4))),
               (w,s,put(q,0,struct.pack("!I",len(w)+1))),(w,s,put(q,4+len(w)-1,b"z")),
               (different,s,q),(w,s[:-1],q),(w,s+b"X",q),(w[:-1],s,q),
               (w,put(s,0,b"\x21"),q),(w,state(0xfffffffa,4,9,5),q),
               (w,state(0xffffffff,3,9,5),q),(w,state((0xfffffffe-(M//2-5))%M,3,9,5),q),
               (put(w,56,bytes([w[56]^1])),s,q)]
        for p in (repair(put(w,53,b"\x18")),repair(put(w,52,b"\x51")),repair(put(w,8,bytes(16))),repair(put(w,40,bytes(2)))):
            cases.append((p,put(s,0,p[8:44]),occupied(p)))
        corrupt=put(w,56,bytes([w[56]^1]))
        cases.append((corrupt,s,occupied(corrupt)))
        for p,t,z in cases:
            want=check(p,t,z)
            for right in (False,True):guard(f,p,t,z,want,right)
        maxw=wire(0,b"x"*65515)
        assert check(maxw,state(0,65515,0,0),occupied(maxw))[0]==65575
        prefix,tail=source.split(b"fn ipv6_tcp_send_enqueue(",1)
        # Each mutant isolates one contract obligation. The capacity mutant
        # must fault or return a different result on an actual guard page.
        muts=[
          (b"compare.le(v1_need,v1_ql)",b"compare.le(v1_need,v1_need)",w,s,q[:len(w)+3],True),
          (b"compare.eq(c6_occupied,c6_len)",b"compare.eq(c6_len,c6_len)",w,s,put(q,0,bytes(4)),False),
          (b"compare.eq(c6_end,c6_nxt)",b"compare.eq(c6_end,c6_end)",w,state(0xfffffffa,4,9,5),q,False),
          (b"compare.lt(c6_total,c6_half)",b"compare.le(c6_total,c6_total)",w,state(0xffffffff,3,9,5),q,False),
          (b"compare.eq(c8_expected,c8_actual)",b"compare.eq(c8_expected,c8_expected)",different,s,q,False),
          (b"compare.eq(v5_w,v5_s)",b"compare.eq(v5_w,v5_w)",w,put(s,0,b"\x21"),q,False),
          (b"call(c9_s,c9_a40,c9_seq)",b"call(c9_s,c9_a40,c9_zero)",w,s,q,False),
          (b"call(c9_q,c9_a0,c9_zero)",b"call(c9_q,c9_a0,c9_length)",w,s,q,False),
          (b"compare.eq(v2_b53,v2_ack)",b"compare.eq(v2_b53,v2_b53)",repair(put(w,53,b"\x18")),s,occupied(repair(put(w,53,b"\x18"))),False),
          (b"compare.ne(v3_sp,v3_zero64)",b"compare.eq(v3_sp,v3_zero64)",repair(put(w,40,bytes(2))),put(s,32,bytes(2)),occupied(repair(put(w,40,bytes(2)))),False)]
        for i,(a,b,p,t,z,guarded) in enumerate(muts):
            assert prefix.count(a)==1,(i,a)
            g,_,_=build(tmp,c,prefix.replace(a,b)+b"fn ipv6_tcp_send_enqueue("+tail,"mutant"+str(i))
            want=oracle(p,t,z)
            if guarded:guard(g,p,t,z,want,True,True)
            else:assert invoke(g,p,t,z)!=want,i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":2*len(cases),"mutants_rejected":len(muts),"native_pre_handoff_cancel":True,"actual_enqueue_cancel_reenqueue":True,"ack_crossing_rejected":True,"actual_nic_tx":False,"actual_socket_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
