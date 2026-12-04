#!/usr/bin/env python3
"""Native pure-ACK update under exclusive, disjoint caller-owned snapshots."""
import argparse, ctypes, json, mmap, os, pathlib, random, runpy, struct, tempfile
base=runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_ack_input.py"))
build,sha,COMPILER,BAD,packet,ack_oracle,oracle=(base[k] for k in ("build","sha","COMPILER","BAD","packet","ack_oracle","oracle"))
SOURCE=pathlib.Path(__file__).resolve().parents[1]/"src/ipv6_tcp_ack_apply.hepta"
M=1<<32
HALF=1<<31
def invoke(f,raw,send,recv):
    a,b,c=(ctypes.create_string_buffer(b"L"+x+b"R") for x in (raw,send,recv))
    before=(a.raw,b.raw,c.raw)
    ret=f(ctypes.addressof(a)+1,len(raw),ctypes.addressof(b)+1,len(send),ctypes.addressof(c)+1,len(recv))
    assert a.raw==before[0] and c.raw==before[2]
    assert b.raw[:1]==before[1][:1] and b.raw[len(send)+1:]==before[1][len(send)+1:]
    return ret,b.raw[1:len(send)+1]
def check(f,raw,send,recv,want):
    got=invoke(f,raw,send,recv)
    assert got==want,(got,want,send.hex(),recv.hex())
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
                ctypes.memmove(p,data,len(data));args.extend((p,len(data)))
            protect=ctypes.CDLL(None,use_errno=True).mprotect
            protect.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
            protect.restype=ctypes.c_int
            for i in range(9):
                mode=(3 if i==4 and send!=want[1] else 1) if i in (1,4,7) else 0
                assert protect(addr+i*page,page,mode)==0
            actual=f(*args),ctypes.string_at(args[2],len(send))
            os._exit(0 if actual==want else 1)
        except BaseException: os._exit(2)
    _,status=os.waitpid(pid,0)
    assert status==0,("guard",right,status)
def exercise(f):
    rng=random.Random(202612011629)
    counts={"advance":0,"duplicate":0,"refused":0}
    def case(una,span,off,flags,n=0,seq=9,rcv=9,wnd=8,opts=b"",pad=0):
        nxt=(una+span)%M; ack=(una+off)%M
        raw=packet(rng,seq,ack,flags,n,opts,pad)
        send=struct.pack("!II",una,nxt);recv=struct.pack("!II",rcv,wnd)
        ok=flags==16 and n==0 and ack_oracle(una,nxt,ack,flags) and oracle(rcv,wnd,seq,n,flags)
        want=((60+len(opts)),struct.pack("!II",ack,nxt)) if ok else (BAD,send)
        check(f,raw,send,recv,want)
        counts["refused" if not ok else "duplicate" if ack==una else "advance"]+=1
    for una in (0,1,0x7fffffff,0x80000000,0xfffffffe,0xffffffff):
        for span in range(9):
            for off in range(-3,12):
                for flags in (0,16,17,18,20,24,80,255):
                    for n in (0,1):case(una,span,off,flags,n)
    for una in (0,0x80000000,0xfffffff0):
        for span in (0,1,HALF-1,HALF,HALF+1,M-1):
            for off in (-1,0,1,span-1,span,span+1,HALF):case(una,span,off,16)
    for _ in range(2000):
        una=rng.randrange(M);span=rng.choice([0,1,HALF-1,HALF,HALF+1,rng.randrange(M)])
        off=rng.choice([-1,0,1,span-1,span,span+1,rng.randrange(M)])
        case(una,span,off,rng.choice([16,16,17,24,80]),rng.randrange(2),9+rng.randrange(-2,10),9,rng.randrange(10),b"\x01"*4,rng.randrange(4))
    return counts
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    compiler=ap.parse_args().compiler.resolve();assert sha(compiler.read_bytes())==COMPILER
    source=SOURCE.read_bytes();parent=SOURCE.with_name("ipv6_tcp_ack_input.hepta").read_bytes()
    assert source.split(b"\n",1)[1].endswith(parent.split(b"\n",1)[1])
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch);f,obj,txt=build(tmp,compiler,source,"apply");counts=exercise(f)
        rng=random.Random(202612011630);send=struct.pack("!II",0xfffffffe,1);recv=struct.pack("!II",9,8)
        raw=packet(rng,9,1,16);dup=packet(rng,9,0xfffffffe,16)
        good=(60,struct.pack("!II",1,1));same=(60,send);bad=(BAD,send)
        corrupt=bytearray(raw);corrupt[56]^=1
        cases=[(raw,send,recv,good),(dup,send,recv,same),(bytes(corrupt),send,recv,bad),
               (packet(rng,9,1,16,1),send,recv,bad),(packet(rng,9,1,17),send,recv,bad),
               (packet(rng,9,2,16),send,recv,bad),(packet(rng,19,1,16),send,recv,bad),
               (raw,send[:7],recv,(BAD,send[:7])),(raw,send,recv[:7],bad),(raw[:-1],send,recv,bad)]
        for data,s,r,want in cases:
            check(f,data,s,r,want)
            for right in (False,True):guard(f,data,s,r,want,right)
        # Exact actual state from previous call is fed back; stale ACK must be refused.
        new=invoke(f,raw,send,recv)[1]
        check(f,dup,new,recv,(BAD,new));check(f,raw,new,recv,(60,new))
        for n in range(16):
            s=(send+b"\0"*8)[:n]; r=(recv+b"\0"*8)[:n]
            check(f,raw,s,recv,good if n==8 else (BAD,s))
            check(f,raw,send,r,good if n==8 else bad)
        # Each mutant must differ from independently computed expected state or return.
        wrap,tail=source.split(b"fn ipv6_tcp_ack_input",1)
        mutations=[
          (b"compare.ne(view,bad)",b"compare.eq(view,bad)",raw,good),
          (b"compare.eq(flags,ackonly)",b"compare.eq(flags,flags)",packet(rng,9,1,17),bad),
          (b"compare.eq(payload,zero)",b"compare.eq(payload,payload)",packet(rng,9,1,16,1),bad),
          (b"compare.eq(old,ack)",b"compare.eq(old,old)",raw,good),
          (b'_ = buffer.store(b,i0,b0)',b'_ = buffer.store(b,i0,b3)',raw,good),
          (b'_ = buffer.store(b,i1,b1)',b'_ = buffer.store(b,i1,b3)',raw,good),
          (b'_ = buffer.store(b,i2,b2)',b'_ = buffer.store(b,i2,b3)',raw,good),
          (b'_ = buffer.store(b,i3,b3)',b'_ = buffer.store(b,i3,b0)',raw,good)]
        for i,(a,b,data,want) in enumerate(mutations):
            assert wrap.count(a)==1
            g,_,_=build(tmp,compiler,wrap.replace(a,b)+b"fn ipv6_tcp_ack_input"+tail,"mutant"+str(i))
            check(f,data,send,recv,want)
            assert invoke(g,data,send,recv)!=want,("mutant",i)
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,
          "stats":counts,"guard_probes":2*len(cases),"shape_cases":32,"mutants_rejected":len(mutations),"replay_cases":2,
          "caller_owned_snapshot_write":True,"atomic_concurrent_state_transition":False,
          "actual_packet_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
