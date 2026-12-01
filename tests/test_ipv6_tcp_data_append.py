#!/usr/bin/env python3
"""Native bounded in-order IPv6 TCP append, with explicit sequential ownership."""
import argparse, ctypes, json, mmap, os, pathlib, random, resource, runpy, struct, tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_input.py"))
build,sha,COMPILER,BAD,packet,ack_oracle=(base[k] for k in ("build","sha","COMPILER","BAD","packet","ack_oracle"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_data_append.hepta"
M=1<<32

def invoke(f,raw,send,recv):
    a,b,c=(ctypes.create_string_buffer(b"L"+x+b"R") for x in (raw,send,recv))
    before=(a.raw,b.raw,c.raw)
    ret=f(ctypes.addressof(a)+1,len(raw),ctypes.addressof(b)+1,len(send),ctypes.addressof(c)+1,len(recv))
    assert a.raw==before[0]
    for x,y,n in ((b,before[1],len(send)),(c,before[2],len(recv))):
        assert x.raw[:1]==y[:1] and x.raw[n+1:]==y[n+1:]
    return ret,b.raw[1:len(send)+1],c.raw[1:len(recv)+1]

def expected(raw,send,recv,n,opts,valid):
    if not valid:return BAD,send,recv
    una,nxt=struct.unpack("!II",send)
    seq,free,used=struct.unpack_from("!III",recv)
    ack=struct.unpack_from("!I",raw,48)[0]
    off=60+len(opts)
    contents=recv[12:12+used]+raw[off:off+n]+recv[12+used+n:]
    return (n<<16)|off,struct.pack("!II",ack,nxt),struct.pack("!III",(seq+n)%M,free-n,used+n)+contents

def guard(f,raw,send,recv,want,right,mutant=False):
    pid=os.fork()
    if pid==0:
        try:
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
            page=mmap.PAGESIZE;mem=mmap.mmap(-1,9*page)
            addr=ctypes.addressof(ctypes.c_char.from_buffer(mem));args=[]
            for i,data in enumerate((raw,send,recv)):
                start=addr+(3*i+1)*page
                assert len(data)<=page
                p=start+page-len(data) if right else start
                ctypes.memmove(p,data,len(data));args.extend((p,len(data)))
            protect=ctypes.CDLL(None,use_errno=True).mprotect
            protect.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
            protect.restype=ctypes.c_int
            for i in range(9):
                mode=(3 if (i==4 and send!=want[1]) or (i==7 and recv!=want[2]) else 1) if i in (1,4,7) else 0
                assert protect(addr+i*page,page,mode)==0
            got=f(*args),ctypes.string_at(args[2],len(send)),ctypes.string_at(args[4],len(recv))
            os._exit(0 if got==want and ctypes.string_at(args[0],len(raw))==raw else 1)
        except BaseException:os._exit(2)
    _,status=os.waitpid(pid,0)
    if mutant:
        assert os.WIFSIGNALED(status) or (os.WIFEXITED(status) and os.WEXITSTATUS(status)==1),("mutant guard",status)
    else:
        assert status==0,("guard",right,status)

def exercise(f):
    rng=random.Random(202612011730)
    counts={"accepted":0,"refused":0}
    def case(seq,next_,una,span,delta,cap,used,n,flags,opts=b"",pad=0,free=None):
        ack=(una+delta)%M;nxt=(una+span)%M
        raw=packet(rng,seq,ack,flags,n,opts,pad)
        if free is None:free=cap-used
        send=struct.pack("!II",una,nxt)
        recv=struct.pack("!III",next_,free,used)+rng.randbytes(cap)
        valid=(flags in (16,24) and n>0 and seq==next_ and free+used==cap and n<=free and ack_oracle(una,nxt,ack,flags))
        want=expected(raw,send,recv,n,opts,valid)
        got=invoke(f,raw,send,recv)
        assert got==want,(seq,next_,una,span,delta,cap,used,n,flags,got[:2],want[:2])
        counts["accepted" if valid else "refused"]+=1
        return raw,send,recv,want
    for next_ in (0,1,M-2,M-1):
        for cap in (0,1,7,16):
            for used in range(cap+1):
                for n in (0,1,2,7,17):
                    for flags in (16,24,17,18,20,0):
                        case(next_,next_,M-2,3,1,cap,used,n,flags)
    for _ in range(3000):
        next_=rng.randrange(M);una=rng.randrange(M);cap=rng.randrange(64);used=rng.randrange(cap+1)
        span=rng.choice([0,1,7,(1<<31)-1,1<<31,M-1])
        delta=rng.choice([-1,0,1,span,span+1])
        case((next_+rng.choice([0,0,1,-1]))%M,next_,una,span,delta,cap,used,rng.randrange(65),
             rng.choice([16,16,24,17,255]),b"\x01"*4,rng.randrange(4))
    case(M-1,M-1,M-2,3,3,65535,20,65515,24)
    case(9,9,7,2,1,9,1,2,16,free=7)
    case(9,9,7,2,1,9,0,1,16,free=0xffffffff)
    return counts,case

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    compiler=ap.parse_args().compiler.resolve();assert sha(compiler.read_bytes())==COMPILER
    source=SOURCE.read_bytes();parent=SOURCE.with_name("ipv6_tcp_ack_apply.hepta").read_bytes()
    assert source.split(b"\n",1)[1].endswith(parent.split(b"\n",1)[1])
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,compiler,source,"append")
        counts,case=exercise(f)
        rng=random.Random(202612011731)
        send=struct.pack("!II",M-2,2);recv=struct.pack("!III",M-1,6,2)+b"AB"+b"!"*6
        raw=packet(rng,M-1,0,24,3,b"\x01"*4)
        good=expected(raw,send,recv,3,b"\x01"*4,True)
        dupack=packet(rng,M-1,M-2,16,3)
        badsum=bytearray(raw);badsum[56]^=1
        malformed=[bytes(badsum),raw[:-1],packet(rng,0,0,24,3),packet(rng,M-1,3,24,3),packet(rng,M-1,0,17,3),packet(rng,M-1,0,16,0),packet(rng,M-1,0,16,7),packet(rng,M-1,0,16,3,b"\x02\x02\x01\x01")]
        cases=[(raw,send,recv,good),(dupack,send,recv,expected(dupack,send,recv,3,b"",True))]
        cases += [(x,send,recv,(BAD,send,recv)) for x in malformed]
        cases += [(raw,send[:7],recv,(BAD,send[:7],recv)),(raw,send,recv[:11],(BAD,send,recv[:11])),
                  (raw,send,recv+b"Z",(BAD,send,recv+b"Z"))]
        for data,s,r,want in cases:
            assert invoke(f,data,s,r)==want
            for right in (False,True):guard(f,data,s,r,want,right)
        first=invoke(f,raw,send,recv);assert first==good
        assert invoke(f,raw,first[1],first[2])==(BAD,first[1],first[2])
        secondraw=packet(rng,2,2,16,3)
        second=invoke(f,secondraw,first[1],first[2]);assert second==expected(secondraw,first[1],first[2],3,b"",True)
        assert struct.unpack_from("!III",second[2])==(5,0,8)
        assert invoke(f,packet(rng,5,2,16,1),second[1],second[2])==(BAD,second[1],second[2])
        # Mutation checks use valid mapped storage; the bounds-bypass control
        # separately runs in a child to distinguish a trap from safe refusal.
        wrap,tail=source.split(b"fn ipv6_tcp_ack_apply",1)
        stale=packet(rng,0,0,24,3)
        oldack=packet(rng,M-1,M-3,24,3)
        malformed_recv=recv+b"Z"
        mutations=[
           (b"compare.eq(seq,next)",b"compare.eq(seq,seq)",stale,send,recv,(BAD,send,recv)),
           (b"compare.le(delta,span)",b"compare.le(delta,delta)",oldack,send,recv,(BAD,send,recv)),
           (b"compare.eq(total,cap)",b"compare.eq(total,total)",raw,send,malformed_recv,(BAD,send,malformed_recv)),
           (b"buffer.store(dr,dstat,data)",b"buffer.store(dr,dstat,flags_bad)",raw,send,recv,good),
           (b"int.add.wrap(px,pn)",b"int.add.wrap(px,px)",raw,send,recv,good),
           (b"int.sub.wrap(pf,pn)",b"int.sub.wrap(pf,pf)",raw,send,recv,good),
           (b"int.add.wrap(pu,pn)",b"int.add.wrap(pu,pu)",raw,send,recv,good),
           (b"compare.eq(to,ta)",b"compare.eq(to,to)",raw,send,recv,good)]
        for i,(a,b,data,s,r,want) in enumerate(mutations):
            assert wrap.count(a)==1
            changed=wrap.replace(a,b)
            if i==3:
                changed=changed.replace(b"  _ = buffer.store(dr,dstat,flags_bad)",b'  flags_bad:u8 = const() {"value":0}\n  _ = buffer.store(dr,dstat,flags_bad)')
            g,_,_=build(tmp,compiler,changed+b"fn ipv6_tcp_ack_apply"+tail,"mutant"+str(i))
            assert invoke(f,data,s,r)==want
            assert invoke(g,data,s,r)!=want,("mutant",i)
        # Exact available capacity is one byte short: the original must
        # refuse on a read-only receiver; removing the bound must fault or
        # produce a wrong state in a guarded child, never silently succeed.
        too_long=packet(rng,M-1,0,16,7)
        refused=(BAD,send,recv)
        guard(f,too_long,send,recv,refused,True)
        pred=b"compare.le(bn,free)"
        assert wrap.count(pred)==1
        g,_,_=build(tmp,compiler,wrap.replace(pred,b"compare.le(bn,bn)")+b"fn ipv6_tcp_ack_apply"+tail,"mutant-bound")
        guard(g,too_long,send,recv,refused,True,True)
        for n in range(17):
            ss=(send+b"X"*9)[:n]
            assert invoke(f,raw,ss,recv)==(good if n==8 else (BAD,ss,recv))
        oversized=struct.pack("!III",M-1,65536,0)+b"Z"*65536
        assert invoke(f,raw,send,oversized)==(BAD,send,oversized)
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,
          "stats":counts,"guard_probes":2*len(cases)+1,"mutants_rejected":len(mutations)+1,"additional_shape_cases":18,"sequential_replay_cases":4,
          "caller_owned_payload_append":True,"atomic_concurrent_state_transition":False,
          "actual_packet_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
