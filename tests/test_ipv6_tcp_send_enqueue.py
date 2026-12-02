#!/usr/bin/env python3
"""Bounded single-slot native transmit staging, not driver transmission."""
import argparse,json,pathlib,random,runpy,struct,tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_send_build.py"))
build,sha,COMPILER,BAD,invoke,guard,req,checksum,valid_addr=(base[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","req","checksum","valid_addr"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_send_enqueue.hepta"
M=1<<32
MAXWIN=65535<<14
S=bytes.fromhex("20010db8000000000000000000000001")
D=S[:-1]+b"\x02"
def state(u,n,w,m):return S+D+struct.pack("!HHIIII",1234,4321,u,n,w,m)
def slot(size,occupied=0):return struct.pack("!I",occupied)+b"!"*size
def put(a,i,b):return a[:i]+b+a[i+len(b):]
def repair(w):
    w=put(w,56,b"\0\0")
    n=struct.unpack_from("!H",w,4)[0]
    ck=checksum(w[8:40]+struct.pack("!I3xB",n,6)+w[40:40+n]+bytes(n%2))
    return put(w,56,struct.pack("!H",ck))
def oracle(w,s,q):
    bad=(BAD,s,q)
    if len(s)!=52 or not 61<=len(w)<=65575 or not len(w)+4<=len(q)<=65579:return bad
    n=len(w)-60
    if w[0]>>4!=6 or w[6]!=6 or struct.unpack_from("!H",w,4)[0]!=20+n or w[52:54]!=b"\x50\x10":return bad
    if not valid_addr(w[8:24]) or not valid_addr(w[24:40]) or not all(struct.unpack_from("!HH",w,40)):return bad
    if checksum(w[8:40]+struct.pack("!I3xB",20+n,6)+w[40:]+bytes(n%2))!=0:return bad
    if s[:36]!=w[8:44] or q[:4]!=bytes(4):return bad
    u,v,win,mss=struct.unpack_from("!IIII",s,36)
    if struct.unpack_from("!I",w,44)[0]!=v or (v-u)%M>=M//2 or win>MAXWIN or mss>65515 or n>mss or (v-u)%M+n>win:return bad
    return len(w),put(s,40,struct.pack("!I",(v+n)%M)),struct.pack("!I",len(w))+w+q[4+len(w):]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=SOURCE.read_bytes();parent=SOURCE.with_name("ipv6_tcp_send_build.hepta").read_bytes()
    assert source.split(b"\n",1)[1].endswith(parent.split(b"\n",1)[1])
    rng=random.Random(202612012225);stats={"accepted":0,"refused":0}
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,c,source,"enqueue")
        serializer,_,_=build(tmp,c,parent,"serializer")
        def wire(nxt,p):
            # Native serializer produces actual staged packet, independent enqueue oracle checks all bytes.
            r=struct.pack("!III",7,8,0)+b"?"*8
            x=invoke(serializer,req(S,D,nxt,nxt,len(p),len(p),p),b"!"*(60+len(p)),r)
            assert x[0]==60+len(p);return x[1]
        def check(w,s,q):
            want=oracle(w,s,q);got=invoke(f,w,s,q);assert got==want,(len(w),s.hex(),len(q),got[0],want[0])
            stats["refused" if want[0]==BAD else "accepted"]+=1
            return got
        for n in (1,2,3,5,31,255,1232,1460,4095,65515):
            for nxt in (0,0xfffffffe):
                w=wire(nxt,rng.randbytes(n))
                for span in (0,4,M//2-1,M//2,M-1):
                    for win in sorted({0,min(M-1,span+n-1),min(M-1,span+n),MAXWIN,MAXWIN+1}):
                        for mss in (n-1,n,65516):
                            if n>4095 and (span!=0 or win not in (n,MAXWIN)):continue
                            check(w,state((nxt-span)%M,nxt,win,mss),slot(len(w)))
        for _ in range(1000):
            n=rng.randrange(1,80);nxt=rng.randrange(M);span=rng.choice([0,4,rng.randrange(M)])
            w=wire(nxt,rng.randbytes(n))
            st=state((nxt-span)%M,nxt,rng.choice([0,span,min(M-1,span+n),MAXWIN]),rng.choice([n-1,n,65515]))
            check(w,st,slot(len(w)+rng.randrange(-1,4),rng.choice([0,0,1,0xffffffff])))
        w=wire(0xfffffffe,b"abcde");s=state(0xfffffffa,0xfffffffe,9,5);q=slot(len(w)+8)
        cases=[(w,s,q),(w,s,slot(len(w))),(w,s,slot(len(w)-1)),(w,s,slot(len(w),1)),
               (w,s[:-1],q),(w,s+b"X",q),(w[:-1],s,q),(w+b"X",s,slot(len(w)+1)),
               (put(w,56,bytes([w[56]^1])),s,q),(repair(put(w,53,b"\x18")),s,q),
               (repair(put(w,52,b"\x51")),s,q),(repair(put(w,44,struct.pack("!I",0xffffffff))),s,q),
               (w,put(s,0,b"\x21"),q),(w,put(s,34,b"\x00\x01"),q),
               (w,state(0xfffffffa,0xfffffffe,8,5),q),(w,state(0xfffffffa,0xfffffffe,9,4),q),
               (w,state(0xfffffffa,0xfffffffe,MAXWIN+1,5),q),(w,state(0xfffffffa,0xfffffffe,9,65516),q)]
        # Match invalid endpoint bytes in both buffers: refusal must not be merely mismatch.
        for off,repl in ((8,bytes(16)),(24,bytes(16)),(8,b"\xff"),(40,bytes(2)),(42,bytes(2))):
            invalid=repair(put(w,off,repl))
            cases.append((invalid,put(s,off-8,repl),q))
        # Valid pure ACK and nonempty packet with valid options are outside this subject.
        pure=base["oracle"](req(S,D,0,0,1,1,b"x"),b"!"*61,struct.pack("!III",7,0,0))[1]
        pure=repair(put(pure[:60],4,struct.pack("!H",20)))
        cases.append((pure,state(0,0,1,1),q))
        opts=repair(put(put(w[:60]+b"\x01"*4+w[60:],4,struct.pack("!H",29)),52,b"\x60"))
        cases.append((opts,s,slot(len(opts))))
        for p,t,z in cases:
            want=check(p,t,z)
            for right in (False,True):guard(f,p,t,z,want,right)
        # Actual result, not fabricated state: reject while occupied, and reject stale sequence even if emptied.
        got=check(w,s,q)
        assert got[0]==65 and struct.unpack_from("!I",got[1],40)[0]==3
        assert check(w,got[1],got[2])[0]==BAD
        emptied=put(got[2],0,bytes(4))
        assert check(w,got[1],emptied)[0]==BAD
        w2=wire(3,b"z");s2=put(got[1],44,struct.pack("!I",10))
        got2=check(w2,s2,emptied);assert got2[0]==61 and struct.unpack_from("!I",got2[1],40)[0]==4
        maxw=wire(0,b"x"*65515)
        assert check(maxw,state(0,0,65515,65515),slot(len(maxw)))[0]==65575
        prefix,tail=source.split(b"fn ipv6_tcp_send_build(",1)
        mutations=[
          (b"compare.le(v1_need,v1_ql)",b"compare.le(v1_need,v1_need)",w,s,slot(len(w)-1),True),
          (b"compare.eq(v5_w,v5_s)",b"compare.eq(v5_w,v5_w)",w,put(s,0,b"\x21"),q,False),
          (b"compare.eq(v6_occupied,v6_zero)",b"compare.eq(v6_occupied,v6_occupied)",w,s,slot(len(w),1),False),
          (b"compare.eq(v6_seq,v6_nxt)",b"compare.eq(v6_seq,v6_seq)",w,state(0xfffffffa,0xffffffff,10,5),q,False),
          (b"compare.le(v6_flight,v6_w64)",b"compare.le(v6_flight,v6_flight)",w,state(0xfffffffa,0xfffffffe,8,5),q,False),
          (b"compare.le(v6_tn,v6_mss)",b"compare.le(v6_tn,v6_tn)",w,state(0xfffffffa,0xfffffffe,9,4),q,False),
          (b"int.add.wrap(v6_nxt,v6_tn)",b"int.add.wrap(v6_nxt,v6_zero)",w,s,q,False),
          (b"call(v9_pq,v9_a0,v9_length)",b"call(v9_pq,v9_a0,v9_pn)",w,s,q,False),
          (b"compare.eq(v2_b53,v2_ack)",b"compare.eq(v2_b53,v2_b53)",repair(put(w,53,b"\x18")),s,q,False),
          (b"buffer.store(v8_dq,v8_at,v8_value)",b"buffer.store(v8_dq,v8_di,v8_value)",w,s,q,False),
          (b"compare.ne(v3_sp,v3_zero64)",b"compare.eq(v3_sp,v3_zero64)",repair(put(w,40,bytes(2))),put(s,32,bytes(2)),q,False)]
        for i,(a,b,p,t,z,guarded) in enumerate(mutations):
            assert prefix.count(a)==1,(i,a)
            g,_,_=build(tmp,c,prefix.replace(a,b)+b"fn ipv6_tcp_send_build("+tail,"mutant"+str(i))
            want=oracle(p,t,z)
            if guarded:guard(g,p,t,z,want,True,True)
            else:assert invoke(g,p,t,z)!=want,i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":2*len(cases),"mutants_rejected":len(mutations),"native_single_slot_enqueue":True,"reservation_cursor_wrap":True,"busy_and_stale_rejected":True,"max_payload_bytes":65515,"actual_socket_io":False,"actual_nic_tx":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
