#!/usr/bin/env python3
"""Native sequence-space admission; compare with independent modular intervals."""
import argparse
import ctypes
import json
import pathlib
import random
import runpy
import struct
import tempfile
import os
import mmap

base = runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_options_input.py"))
build, sha, COMPILER, BAD, packet, resign = (
    base[k] for k in ("build","sha","COMPILER","BAD","packet","resign")
)
SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/ipv6_tcp_window_input.hepta"
M = 1 << 32
MAX = 65535 << 14

def frame(rng, seq, flags, n, opts=b"", pad=0):
    raw = bytearray(packet(rng, opts, n, pad))
    struct.pack_into("!I",raw,44,seq % M)
    raw[53] = flags
    return resign(raw)

def invoke(f, raw, state):
    a = ctypes.create_string_buffer(b"R"+raw+b"Z")
    b = ctypes.create_string_buffer(b"reply sentinel")
    c = ctypes.create_string_buffer(b"S"+state+b"T")
    before = (a.raw,b.raw,c.raw)
    got = f(ctypes.addressof(a)+1,len(raw),b,14,ctypes.addressof(c)+1,len(state))
    assert (a.raw,b.raw,c.raw)==before,"mutated inputs"
    return got

def oracle(nxt,wnd,seq,n,flags):
    if wnd>MAX:
        return False
    length=n+int(bool(flags&1))+int(bool(flags&2))
    # Check the two half-open linear pieces of the circular receive window.
    def contains(x):
        x %= M
        end=nxt+wnd
        return nxt<=x<min(end,M) or (end>M and 0<=x<end-M)
    if length==0:
        return seq==nxt if wnd==0 else contains(seq)
    return wnd!=0 and (contains(seq) or contains(seq+length-1))

def exercise(f):
    rng=random.Random(612012031)
    stats={"accepted":0,"refused":0}
    def check(nxt,wnd,delta,n,flags,opts=b"",pad=0):
        seq=(nxt+delta)%M
        raw=frame(rng,seq,flags,n,opts,pad)
        state=struct.pack("!II",nxt,wnd)
        expected=(n<<16)|(60+len(opts)) if oracle(nxt,wnd,seq,n,flags) else BAD
        got=invoke(f,raw,state)
        assert got==expected,(nxt,wnd,delta,n,flags,expected,got)
        stats["refused" if expected==BAD else "accepted"]+=1
    for nxt in (0,1,0x7fffffff,0xfffffffe,0xffffffff,0x12345678):
        for wnd in range(9):
            for delta in range(-10,13):
                for n in (0,1,2,5,10):
                    for flags in (0,1,2,3):
                        check(nxt,wnd,delta,n,flags)
    for _ in range(2000):
        nxt=rng.randrange(M)
        wnd=rng.choice([0,1,2,MAX,MAX+1,0xffffffff,rng.randrange(MAX+1)])
        delta=rng.choice([-1,0,1,wnd-1,wnd,wnd+1,-32,rng.randrange(M)])
        check(nxt,wnd,delta,rng.randrange(32),rng.randrange(256),b"\x01"*4,rng.randrange(4))
    for nxt in (0,0xfffffff0):
        for wnd in (0,1,MAX,MAX+1):
            for delta in (-65514,-65513,-1,0,1,wnd-1,wnd):
                check(nxt,wnd,delta,65515,3)
    return stats

def guard(f,raw,state,expected,right):
    pid=os.fork()
    if pid==0:
        try:
            page=mmap.PAGESIZE
            mem=mmap.mmap(-1,6*page)
            addr=ctypes.addressof(ctypes.c_char.from_buffer(mem))
            p=addr+2*page-len(raw) if right else addr+page
            s=addr+5*page-len(state) if right else addr+4*page
            ctypes.memmove(p,raw,len(raw))
            ctypes.memmove(s,state,len(state))
            protect=ctypes.CDLL(None,use_errno=True).mprotect
            protect.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
            protect.restype=ctypes.c_int
            for i in range(6):
                assert protect(addr+i*page,page,1 if i in (1,4) else 0)==0
            got=f(p,len(raw),addr,0,s,len(state))
            os._exit(0 if got==expected else 1)
        except BaseException:
            os._exit(2)
    _,status=os.waitpid(pid,0)
    assert status==0,("guard",right,status)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",type=pathlib.Path,required=True)
    compiler=ap.parse_args().compiler.resolve()
    assert sha(compiler.read_bytes())==COMPILER
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch)
        f,obj,txt=build(tmp,compiler,source,"window")
        stats=exercise(f)
        rng=random.Random(612012032)
        raw=frame(rng,7,0,0)
        valid=struct.pack("!II",7,0)
        for n in range(16):
            state=(valid+b"\0"*8)[:n]
            assert invoke(f,raw,state)==(60 if n==8 else BAD)
        malformed=bytearray(raw);malformed[56]^=1
        assert invoke(f,bytes(malformed),valid)==BAD
        badopt=frame(rng,7,0,0,b"\x02\x02\x01\x01")
        assert invoke(f,badopt,valid)==BAD
        for data,state,want in [(raw,valid,60),(raw,valid[:7],BAD),(raw[:-1],valid,BAD),(badopt,valid,BAD)]:
            for right in (False,True):
                guard(f,data,state,want,right)
        mutants=[
            (b"compare.eq(size,eight)",b"compare.eq(size,size)",raw,valid+b"\0",BAD),
            (b"compare.le(wnd,maxwnd)",b"compare.le(wnd,wnd)",raw,struct.pack("!II",7,MAX+1),BAD),
            (b"compare.eq(zd,zz)",b"compare.eq(zd,zd)",raw,struct.pack("!II",8,0),BAD),
            (b"compare.lt(od,ow)",b"compare.le(od,ow)",raw,struct.pack("!II",6,1),BAD),
            (b"compare.lt(nz,nw)",b"compare.le(nz,nw)",frame(rng,7,0,1),valid,BAD),
            (b"int.add.wrap(bytes,fin)",b"int.add.wrap(bytes,zero_fin)",frame(rng,7,1,0),valid,BAD),
            (b"int.add.wrap(withfin,syn)",b"int.add.wrap(withfin,zero_syn)",frame(rng,7,2,0),valid,BAD),
            (b"int.sub.wrap(pl,pone)",b"int.add.wrap(pl,pone)",frame(rng,5,0,1),struct.pack("!II",7,1),BAD),
            (b"bool.or(first,last)",b"bool.and(first,last)",frame(rng,6,0,2),struct.pack("!II",7,1),2<<16|60),
        ]
        # Nonempty zero-window branch has no accepting endpoint even if
        # reached, so replace that branch with the incorrect accept path.
        mutants[4]=(b"branch open endpoints(nv,nd,nw,nl) reject()",b"branch open endpoints(nv,nd,nw,nl) accept(nv)",frame(rng,7,0,1),valid,BAD)
        for i,(a,b,data,state,want) in enumerate(mutants):
            assert source.count(a)==1
            mutant=source.replace(a,b)
            if i==5: mutant=mutant.replace(b"  withfin:u32",b'  zero_fin:u32 = const() {"value":0}\n  withfin:u32',1)
            if i==6: mutant=mutant.replace(b"  seglen:u32",b'  zero_syn:u32 = const() {"value":0}\n  seglen:u32',1)
            g,_,_=build(tmp,compiler,mutant,"mutant"+str(i))
            assert invoke(f,data,state)==want
            assert invoke(g,data,state)!=want,("undetected mutant",i)
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,
            "stats":stats,"mutants_rejected":len(mutants),"guard_probes":8,"shape_cases":16,
            "malformed_packet_cases":2,"actual_packet_io":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":
    main()
