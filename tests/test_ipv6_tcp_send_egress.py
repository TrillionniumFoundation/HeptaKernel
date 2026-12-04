#!/usr/bin/env python3
"""Exclusive software-queue transfer, not NIC transmission or ACK authority."""
import argparse,ctypes,json,mmap,os,pathlib,random,runpy,struct,tempfile
gen=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_send_generation.py"))
cancel=gen["cancel"]
build,sha,COMPILER,BAD,invoke,req,state,slot,put,meta,request,MAX,S,D=(gen[k] for k in ("build","sha","COMPILER","BAD","invoke","req","state","slot","put","meta","request","MAX","S","D"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_send_egress.hepta"
N=65579
def pair():return slot(N-4)+bytes(4)+b"~"*(N-4)
def oracle(w,s,q):
    bad=(BAD,s,q)
    if len(q)!=2*N or len(s)!=69:return bad
    g,e,op=struct.unpack_from("!QQB",s,52)
    if op in (0,1):
        r,ss,qq=gen["oracle"](w,s,q[:N])
        return bad if r==BAD else (r,ss,qq+q[N:])
    if op!=2 or g!=e or g==MAX or q[N:N+4]!=bytes(4):return bad
    r,_,qq=cancel["oracle"](w,s[:52],q[:N])
    if r==BAD:return bad
    una,nxt,win,mss=struct.unpack_from("!IIII",s,36)
    if win>65535<<14 or mss>65515 or (nxt-una)%(1<<32)>win or len(w)-60>mss:return bad
    return r,put(s,52,struct.pack("!Q",g+1)),qq+struct.pack("!I",len(w))+w+q[N+4+len(w):]
def guard(f,w,s,q,want,right):
    pid=os.fork()
    if pid==0:
        try:
            page=mmap.PAGESIZE; maps=[]; args=[]
            libc=ctypes.CDLL(None,use_errno=True)
            libc.mprotect.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
            for index,data in enumerate((w,s,q)):
                span=max(page,((len(data)+page-1)//page)*page)
                mem=mmap.mmap(-1,span+2*page); maps.append(mem)
                base=ctypes.addressof(ctypes.c_char.from_buffer(mem))
                pos=base+page+(span-len(data) if right else 0)
                ctypes.memmove(pos,data,len(data));args.extend((pos,len(data)))
                assert libc.mprotect(base,page,0)==0
                assert libc.mprotect(base+page+span,page,0)==0
                expected=(w,want[1],want[2])[index]
                if data==expected:assert libc.mprotect(base+page,span,1)==0
            ret=f(*args)
            got=ret,ctypes.string_at(args[2],len(s)),ctypes.string_at(args[4],len(q))
            os._exit(0 if got==want and ctypes.string_at(args[0],len(w))==w else 1)
        except BaseException:os._exit(2)
    _,status=os.waitpid(pid,0);assert status==0,("guard",right,status)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=SOURCE.read_bytes();p=SOURCE.with_name("ipv6_tcp_send_generation.hepta").read_bytes()
    parent=p.split(b"fn gen_cancel(",1)[1]
    changed=parent.replace(b'v1_maxq:usize = const() {"value":65579}',b'v1_maxq:usize = const() {"value":131158}')
    assert source.endswith(b"fn gen_cancel("+changed)
    rng=random.Random(202612020130);stats={"stage":0,"cancel":0,"transfer":0,"refused":0}
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,c,source,"egress")
        serializer,_,_=build(tmp,c,SOURCE.with_name("ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def wire(seq,p):
            r=struct.pack("!III",7,8,0)+b"?"*8
            got=invoke(serializer,req(S,D,seq,seq,len(p),len(p),p),b"!"*(60+len(p)),r)
            assert got[0]==60+len(p);return got[1]
        def check(w,s,q):
            want=oracle(w,s,q);got=invoke(f,w,s,q);assert got==want,(len(w),s.hex(),len(q),got[0],want[0])
            stats["refused" if want[0]==BAD else ("stage","cancel","transfer")[s[68]]]+=1
            return got
        w=wire(0xfffffffe,b"abcde");initial=state(0xfffffffa,0xfffffffe,12,5);empty=pair()
        for g in (0,1,0xffffffff,1<<32,MAX-2):
            a=check(w,meta(initial,g,g,0),empty);assert a[0]==65
            b=check(w,request(a[1],g+1,2),a[2]);assert b[0]==65
            assert b[1][:52]==a[1][:52] and b[2][:4]==bytes(4) and b[2][N:N+4]==struct.pack("!I",65)
            assert b[2][N+4:N+69]==w and b[2][4:N]==a[2][4:N]
            assert check(w,request(b[1],g+1,2),b[2])[0]==BAD
            assert check(w,request(b[1],g+2,1),b[2])[0]==BAD
            if g<MAX-4:
                w2=wire(3,b"z")
                c2=check(w2,request(b[1],g+2,0),b[2]);assert c2[0]==61
                assert check(w2,request(c2[1],g+3,2),c2[2])[0]==BAD
                c3=check(w2,request(c2[1],g+3,1),c2[2]);assert c3[0]==61 and c3[2][N:]==b[2][N:]
        a=check(w,meta(initial,4,4,0),empty);pending=a[2];ticket=request(a[1],5,2)
        busy=put(pending,N,struct.pack("!I",1))
        shrunk=put(ticket,44,struct.pack("!I",8))
        smallmss=put(ticket,48,struct.pack("!I",4))
        assert check(w,shrunk,pending)[0]==BAD
        assert check(w,smallmss,pending)[0]==BAD
        assert check(w,request(shrunk,5,1),pending)[0]==65
        assert check(w,request(smallmss,5,1),pending)[0]==65
        cases=[(w,ticket,pending),(w,ticket,busy),(w,ticket,pending[:-1]),(w,ticket,pending+b"x"),
               (w,ticket[:-1],pending),(w,request(a[1],4,2),pending),(w,request(a[1],5^(1<<32),2),pending),
               (w,request(a[1],5,3),pending),(w,meta(a[1][:52],MAX,MAX,2),pending),
               (w,ticket,put(pending,4+len(w)-1,b"z")),(w,ticket,put(pending,0,bytes(4))),
               (w,put(ticket,40,struct.pack("!I",4)),pending),(w[:-1],ticket,pending),
               (w,shrunk,pending),(w,smallmss,pending),
               (w,put(ticket,44,struct.pack("!I",(65535<<14)+1)),pending),
               (w,put(ticket,48,struct.pack("!I",65516)),pending)]
        for raw,st,q in cases:
            want=check(raw,st,q)
            for right in (False,True):guard(f,raw,st,q,want,right)
        for _ in range(250):
            n=rng.randrange(1,120);seq=rng.randrange(1<<32);g=rng.choice([0,0xffffffff,MAX-2,rng.randrange(MAX-1)])
            ww=wire(seq,rng.randbytes(n));a2=check(ww,meta(state(seq,seq,n,n),g,g,0),empty)
            st=request(a2[1],rng.choice([g+1,g+1,g,g+1^(1<<32)]),rng.choice([1,2,2,3]))
            q=a2[2]
            if rng.randrange(4)==0:q=put(q,N,struct.pack("!I",rng.choice([1,65575,0xffffffff])))
            if rng.randrange(5)==0:q=put(q,4+rng.randrange(len(ww)),b"\xff")
            check(ww,st,q)
        maxw=wire(0,b"x"*65515);mx=check(maxw,meta(state(0,0,65515,65515),7,7,0),empty)
        mt=request(mx[1],8,2)
        assert check(maxw,mt,mx[2])[0]==65575
        for right in (False,True):guard(f,maxw,mt,mx[2],oracle(maxw,mt,mx[2]),right)
        # Mutate only the new wrapper, transfer or independent preflight, never the oracle.
        prefix,tail=source.split(b"fn gen_cancel(",1)
        mutations=[
            (b"compare.eq(ql,qexact)",b"compare.eq(ql,ql)",w,ticket,pending[:-1]),
            (b"compare.eq(hi,ehi)",b"compare.eq(hi,hi)",w,request(a[1],5^(1<<32),2),pending),
            (b"compare.le(op,one)",b"compare.le(op,op)",w,request(a[1],5,3),pending),
            (b"compare.eq(occupied,zero)",b"compare.eq(occupied,occupied)",w,ticket,busy),
            (b"compare.eq(c8_expected,c8_actual)",b"compare.eq(c8_expected,c8_expected)",w,ticket,put(pending,4+len(w)-1,b"z")),
            (b"compare.eq(c6_end,c6_nxt)",b"compare.eq(c6_end,c6_end)",w,put(ticket,40,struct.pack("!I",4)),pending),
            (b"buffer.store(bq,dest_at,value)",b"buffer.store(bq,source_at,value)",w,ticket,pending),
            (b"call(pq,second,pl)",b"call(pq,second,pzero)",w,ticket,pending),
            (b"call(pq,first,pzero)",b"call(pq,first,pl)",w,ticket,pending),
            (b"call(ps,p56,pl)",b"call(ps,p56,ph)",w,ticket,pending),
            (b"compare.le(kspan,kwin)",b"compare.le(kspan,kspan)",w,shrunk,pending),
            (b"compare.le(kpayload,kmss)",b"compare.le(kpayload,kpayload)",w,smallmss,pending),
            (b"compare.le(kwin,kmaxwin)",b"compare.le(kwin,kwin)",w,put(ticket,44,struct.pack("!I",(65535<<14)+1)),pending),
            (b"compare.le(kmss,kmaxmss)",b"compare.le(kmss,kmss)",w,put(ticket,48,struct.pack("!I",65516)),pending)]
        for i,(old,new,raw,st,q) in enumerate(mutations):
            assert prefix.count(old)==1,(i,old)
            mutant,_,_=build(tmp,c,prefix.replace(old,new)+b"fn gen_cancel("+tail,"mutant"+str(i))
            assert invoke(mutant,raw,st,q)!=oracle(raw,st,q),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":2*len(cases)+2,"mutants_rejected":len(mutations),"exact_software_egress_copy":True,"busy_destination_refused":True,"pending_cancel_after_transfer_refused":True,"next_pending_cancel_preserves_egress":True,"max_packet":65575,"current_window_and_mss_rechecked":True,"actual_nic_tx":False,"ack_authority":False,"concurrent_transaction":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
