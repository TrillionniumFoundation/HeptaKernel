#!/usr/bin/env python3
"""Stable snapshot ACK admission, not a TCP state transition."""
import argparse, ctypes, json, mmap, os, pathlib, random, runpy, struct, tempfile

base = runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_window_input.py"))
build,sha,COMPILER,BAD,frame,resign,oracle = (base[k] for k in ("build","sha","COMPILER","BAD","frame","resign","oracle"))
SOURCE = pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_ack_input.hepta"
M=1<<32
HALF=1<<31

def packet(rng, seq, ack, flags, n=0, opts=b"", pad=0):
    raw=bytearray(frame(rng,seq,flags,n,opts,pad))
    struct.pack_into("!I",raw,48,ack%M)
    return resign(raw)

def invoke(f,raw,send,recv):
    a,b,c=(ctypes.create_string_buffer(b"L"+x+b"R") for x in (raw,send,recv))
    before=(a.raw,b.raw,c.raw)
    result=f(ctypes.addressof(a)+1,len(raw),ctypes.addressof(b)+1,len(send),ctypes.addressof(c)+1,len(recv))
    assert (a.raw,b.raw,c.raw)==before,"mutation"
    return result

def ack_oracle(una,nxt,ack,flags):
    # Lift into an ordinary interval starting at UNA, without signed casts.
    end=nxt if nxt>=una else nxt+M
    if end-una>=HALF or not flags&16 or flags&6:
        return False
    return una<=ack<=end or una<=ack+M<=end

def guard(f,raw,send,recv,want,right):
    pid=os.fork()
    if pid==0:
        try:
            page=mmap.PAGESIZE
            mem=mmap.mmap(-1,9*page)
            addr=ctypes.addressof(ctypes.c_char.from_buffer(mem))
            args=[]
            for i,data in enumerate((raw,send,recv)):
                start=addr+(3*i+1)*page
                p=start+page-len(data) if right else start
                ctypes.memmove(p,data,len(data))
                args.extend((p,len(data)))
            protect=ctypes.CDLL(None,use_errno=True).mprotect
            protect.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
            protect.restype=ctypes.c_int
            for i in range(9):
                assert protect(addr+i*page,page,1 if i in (1,4,7) else 0)==0
            os._exit(0 if f(*args)==want else 1)
        except BaseException:
            os._exit(2)
    _,status=os.waitpid(pid,0)
    assert status==0,("guard",right,status)

def exercise(f):
    rng=random.Random(612012117)
    stats={"duplicate":0,"advance":0,"refused":0}
    def check(una,span,offset,flags,n=0,seq=9,rcv=9,wnd=8,opts=b"",pad=0):
        nxt=(una+span)%M
        ack=(una+offset)%M
        raw=packet(rng,seq,ack,flags,n,opts,pad)
        send=struct.pack("!II",una,nxt)
        recv=struct.pack("!II",rcv,wnd)
        valid=ack_oracle(una,nxt,ack,flags) and oracle(rcv,wnd,seq,n,flags)
        want=(n<<16)|(60+len(opts)) if valid else BAD
        got=invoke(f,raw,send,recv)
        assert got==want,(una,span,offset,flags,seq,rcv,wnd,n,got,want)
        stats["refused" if not valid else "duplicate" if ack==una else "advance"]+=1
    for una in (0,1,0x7fffffff,0x80000000,0xfffffffe,0xffffffff):
        for span in range(9):
            for offset in range(-3,12):
                for flags in (0,16,17,18,20,24,80,255):
                    check(una,span,offset,flags,offset%3)
    for una in (0,0x80000000,0xfffffff0):
        for span in (0,1,HALF-1,HALF,HALF+1,M-1):
            for offset in (-1,0,1,span-1,span,span+1,HALF):
                check(una,span,offset,16)
    for _ in range(3000):
        una=rng.randrange(M)
        span=rng.choice([0,1,HALF-1,HALF,HALF+1,rng.randrange(M)])
        offset=rng.choice([-1,0,1,span-1,span,span+1,rng.randrange(M)])
        check(una,span,offset,rng.randrange(256),rng.randrange(10),9+rng.randrange(-2,10),9,rng.randrange(10),b"\x01"*4,rng.randrange(4))
    return stats

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",type=pathlib.Path,required=True)
    compiler=ap.parse_args().compiler.resolve()
    assert sha(compiler.read_bytes())==COMPILER
    source=SOURCE.read_bytes()
    parent=SOURCE.with_name("ipv6_tcp_window_input.hepta").read_bytes()
    assert source.split(b"\n",1)[1].endswith(parent.split(b"\n",1)[1])
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch)
        f,obj,txt=build(tmp,compiler,source,"ack")
        stats=exercise(f)
        rng=random.Random(612012118)
        raw=packet(rng,9,7,16)
        send=struct.pack("!II",7,8)
        recv=struct.pack("!II",9,0)
        for n in range(16):
            for send_shape,recv_shape in (((send+b"\0"*8)[:n],recv),(send,(recv+b"\0"*8)[:n])):
                assert invoke(f,raw,send_shape,recv_shape)==(60 if n==8 else BAD)
        bad=bytearray(raw);bad[56]^=1
        badopt=packet(rng,9,7,16,opts=b"\x02\x02\x01\x01")
        outwindow=packet(rng,10,7,16)
        cases=[(raw,send,recv,60),(raw,send[:7],recv,BAD),(raw,send,recv[:7],BAD),
               (raw[:-1],send,recv,BAD),(bytes(bad),send,recv,BAD),(badopt,send,recv,BAD),
               (outwindow,send,recv,BAD),(packet(rng,9,9,16),send,recv,BAD)]
        for data,s,r,want in cases:
            assert invoke(f,data,s,r)==want
            for right in (False,True): guard(f,data,s,r,want,right)
        mutants=[
            (b"compare.eq(size,eight)",b"compare.eq(size,size)",raw,send+b"\0",recv,BAD),
            (b"compare.eq(ackbit,ackmask)",b"compare.eq(ackbit,ackbit)",packet(rng,9,7,0),send,recv,BAD),
            (b"compare.eq(controls,zero)",b"compare.eq(controls,controls)",packet(rng,9,7,20),send,recv,BAD),
            (b"compare.eq(controls,zero)",b"compare.eq(controls,controls)",packet(rng,9,7,18),send,struct.pack("!II",9,2),BAD),
            (b"compare.lt(span,half)",b"compare.le(span,half)",raw,struct.pack("!II",7,7+HALF),recv,BAD),
            (b"compare.le(delta,aspan)",b"compare.lt(delta,aspan)",packet(rng,9,8,16),send,recv,60),
            (b"compare.le(delta,aspan)",b"compare.le(delta,delta)",packet(rng,9,9,16),send,recv,BAD),
            (b'ack_at:usize = const() {"value":48}',b'ack_at:usize = const() {"value":44}',raw,send,recv,60),
            (b"int.sub.wrap(ack,au)",b"int.sub.wrap(au,ack)",packet(rng,9,8,16),send,recv,60),
        ]
        for i,(a,b,data,s,r,want) in enumerate(mutants):
            # Parent has its own size check; mutate only the new wrapper.
            wrapper,tail=source.split(b"fn ipv6_tcp_window_input",1)
            assert wrapper.count(a)==1
            g,_,_=build(tmp,compiler,wrapper.replace(a,b)+b"fn ipv6_tcp_window_input"+tail,"mutant"+str(i))
            assert invoke(f,data,s,r)==want
            assert invoke(g,data,s,r)!=want,("undetected mutant",i)
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,
            "stats":stats,"mutants_rejected":len(mutants),"guard_probes":2*len(cases),"shape_cases":32,
            "actual_packet_io":False,"state_transition":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":
    main()
