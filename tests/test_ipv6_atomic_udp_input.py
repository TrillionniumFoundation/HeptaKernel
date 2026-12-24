#!/usr/bin/env python3
"""Strict immediate atomic UDP receive view vs Linux C and incumbent native UDP."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_linux_ipv6_find_hdr as find
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_ext_dispatch as dispatch
import test_net_udp6_endpoints as endpoint
import test_net_ipv6_exthdr_qemu as qemu

ROOT=base.ROOT
SOURCE=ROOT/"src/ipv6_atomic_udp_input.hepta"
ADAPTER=ROOT/"arch/x86_64/net_ipv6_atomic_input_views.S"
INCUMBENT=ROOT/"src/net_ethernet_udp6.hepta"
INCUMBENT_SHA="a7f2dd7a4b4ecc2e8b571b566025256ad1581e636fabec4f8ea06bc2c91767d4"

def atomic_frame(port,data,flags=0,reserved=0,next_header=17):
    old=endpoint.packet(port,data)[14:]
    frag=bytes((next_header,reserved))+struct.pack("!HI",flags,0x12345678)
    return inspect.make_frame(inspect.make_ip(44,frag+old[40:]))

def raw_expected(skip,find_oracle,p):
    if not 56<=len(p)<=65575 or p[0]>>4!=6 or p[6]!=44:return base.C_BAD
    n=int.from_bytes(p[4:6],"big")
    if n<16 or 40+n>len(p):return base.C_BAD
    if p[40]!=17 or p[41]!=0 or p[42:44]!=b"\0\0":return base.C_BAD
    off,meta=base.original(skip,p[:40+n],40,44)
    assert (off,meta)==(48,b"\x11\0\0")
    if find_oracle is not None:
        r,m=find.original(find_oracle,p[:40+n],0,-1,0,3)
        assert r==17 and int.from_bytes(m[:4],"little")==48 and m[4:6]==b"\0\0" and int.from_bytes(m[6:10],"little")&1
    size=n-8
    if int.from_bytes(p[52:54],"big")!=size or p[54:56]==b"\0\0":return base.C_BAD
    if dispatch.checksum(p[8:40]+struct.pack("!I3xB",size,17)+p[48:48+size])!=0:return base.C_BAD
    return ((size-8)<<16)|56

def composed_expected(skip,find_oracle,frame,cap=2048):
    r,meta=dispatch.expected(skip,frame,cap)
    if r in (base.ABI_BAD,):return r,meta
    if meta[7]==1:
        n=inspect.admitted(frame,cap,0);assert n is not None
        return raw_expected(skip,find_oracle,frame[14:n]),meta
    return r,meta

def build_subjects(d,core,src=None):
    source=SOURCE.read_bytes() if src is None else src
    assert base.sha(dispatch.UDP.read_bytes())==dispatch.UDP_LOCK
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    old=[
       ("atom-admit",inspect.ADMIT.read_bytes(),"eth_admit"),
       ("atom-exthdr",inspect.RAW.read_bytes(),"ipv6_exthdr_datagram"),
       ("atom-gate",dispatch.GATE.read_bytes(),"ipv6_dispatch_gate"),
       ("atom-direct",dispatch.UDP.read_bytes(),"ipv6_udp_input"),
       ("atom-input",source,"ipv6_atomic_udp_input"),
    ]
    subjects=[qemu.subject(d,name,core,blob,{"f0":sym}) for name,blob,sym in old]
    a=d/"atom-views.o";da=d/"atom-dispatch.o";ad=d/"atom-adapters.o"
    base.cmd("cc","-c","-o",str(a),str(ADAPTER));base.cmd("cc","-c","-o",str(da),str(dispatch.ADAPTER))
    base.cmd("ld","-r","-o",str(ad),str(a),str(da))
    return subjects,ad

def build(d,core,src=None):
    subjects,adapter=build_subjects(d,core,src)
    so=d/"atom.so";base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in subjects))
    lib=ctypes.CDLL(str(so))
    for _,machine,sym,offset in subjects:
        addr=ctypes.cast(getattr(lib,sym),ctypes.c_void_p).value-offset
        assert ctypes.string_at(addr,len(machine))==machine
    return inspect.configure(lib.ipv6_atomic_udp_input),inspect.configure(lib.net_ipv6_atomic_input_view),{"shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in subjects}}

def cases():
    rng=random.Random(0x9122418)
    for n in (0,1,2,3,7,8,31,127,511,1232,1448,65519):
        for _ in range(4):
            frame=atomic_frame(3771,rng.randbytes(n));p=frame[14:]
            yield p
            for off in (4,5,6,40,41,42,43,52,53,54,55,len(p)-1):
                q=bytearray(p);q[off]^=1;yield bytes(q)
            for k in (0,39,40,47,48,55,len(p)-1):
                yield p[:k]
            q=bytearray(p);q[54:56]=bytes(2);yield bytes(q)
            yield p+b"X"*min(2,65575-len(p))
    for raw in range(65536):yield atomic_frame(7,b"a",flags=raw)[14:]
    for res in range(256):yield atomic_frame(7,b"b",reserved=res)[14:]
    for i in range(12000):
        payload=rng.randbytes(rng.randrange(0,1449))
        q=bytearray(atomic_frame(3771,payload,flags=rng.choice((0,1,2,4,6,8,65535)),reserved=rng.choice((0,0,1)),next_header=rng.choice((17,17,44,60,59)))[14:])
        if rng.randrange(3)==0:q=q[:rng.randrange(len(q)+1)]
        yield bytes(q)
    # Outer extension header or double fragment outside immediate atomic policy.
    for initial in (0,43,51,60):
        for n in (0,1,8,127):
            p=atomic_frame(7,bytes(n))[14:]
            yield inspect.make_ip(initial,bytes((44,0))+bytes(6)+p[40:])
    for n in range(56):yield bytes(n)

def compare(raw,frame,skip,find_oracle):
    counts={"raw":0,"raw_valid":0,"composed":0,"atomic_comp_valid":0,"direct_comp_valid":0}
    for p in cases():
        want=raw_expected(skip,find_oracle,p)
        got=inspect.call(raw,p,7)
        assert got==(want,b"\xa5"*7),("atomic raw",len(p),want,got[0])
        counts["raw"]+=1;counts["raw_valid"]+=want!=base.C_BAD
        if 48<=len(p)<=1504:
            wire=inspect.make_frame(p)
            exp=composed_expected(skip,find_oracle,wire)
            actual=inspect.call(frame,wire,2048)
            assert actual==exp,("atomic composed",len(p),exp[0],actual[0])
            counts["composed"]+=1
            counts["atomic_comp_valid"]+=exp[0] not in (base.ABI_BAD,base.C_BAD) and exp[1][7]==1
    for wire in dispatch.traffic():
        exp=dispatch.expected(skip,wire,2048)
        # Existing direct behavior remains exactly the same. Atomics are
        # separately qualified rather than assuming previous class1 rejection.
        if exp[0] not in (base.ABI_BAD,base.C_BAD) or exp[0]==base.ABI_BAD or exp[1][7]!=1:
            assert inspect.call(frame,wire,2048)==exp,("direct unchanged",len(wire),exp[0])
            counts["direct_comp_valid"]+=exp[0] not in (base.ABI_BAD,base.C_BAD)
    return counts

def incumbent_test(d,core,raw,skip,find_oracle):
    src=INCUMBENT.read_bytes();assert base.sha(src)==INCUMBENT_SHA
    reply,h=base.build_native(core,src,d,"existing-atomic-reply")
    counts={"common_valid":0,"reserved_policy_narrower":0,"common_refusal":0}
    for flags,reserved in [(x,0) for x in range(65536)]+[(0,x) for x in range(1,256)]:
        frame=atomic_frame(7,b"abc",flags=flags,reserved=reserved)
        p=frame[14:]
        old,_=inspect.call(reply,frame,2048)
        new,_=inspect.call(raw,p,0)
        orig_off,orig_meta=base.original(skip,p,40,44)
        # Linux masks low three offset bits for skip/nonfirst; it does not
        # impose this strict owner's reserved-byte/bit policy.
        assert (orig_off==48)==((flags&0xfff8)==0)
        old_ok=old!=base.C_BAD;new_ok=new!=base.C_BAD
        assert old_ok==((flags&0xfff9)==0)
        assert new_ok==(flags==0 and reserved==0)
        counts["common_valid" if new_ok else "reserved_policy_narrower" if old_ok else "common_refusal"]+=1
    for size in (0,1,2,7,8,31,511,1232,1444):
        frame=atomic_frame(7,bytes(size))
        old,_=inspect.call(reply,frame,2048);new,_=inspect.call(raw,frame[14:],0)
        assert old!=base.C_BAD and new==((size<<16)|56),("incumbent common frame",size,old,new)
        for off in (66,67,68,69,len(frame)-1):
            altered=bytearray(frame);altered[off]^=1
            oo,_=inspect.call(reply,bytes(altered),2048)
            nn,_=inspect.call(raw,bytes(altered)[14:],0)
            assert oo==nn==base.C_BAD
    return {**counts,"old_native_hashes":h}

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes();old=dispatch.UDP.read_bytes()
    suffix=old.split(b"block udp_length6(",1)[1]
    assert src.split(b"block udp_length6(",1)[1]==suffix.replace(b'l_at:usize = const() {"value":44}',b'l_at:usize = const() {"value":52}').replace(b'l_ck_at:usize = const() {"value":46}',b'l_ck_at:usize = const() {"value":54}').replace(b'b_start:u64 = const() {"value":40}',b'b_start:u64 = const() {"value":48}')
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);skip,_=base.build_oracle(a.linux_source,d);find_oracle,_=find.build_oracle(a.linux_source,d)
        raw,view,receipt=build(d,core);cnt=compare(raw,view,skip,find_oracle);inc=incumbent_test(d,core,raw,skip,find_oracle)
        mutants=(
           (b"compare.eq(fflags,fz64)",b"compare.eq(fflags,fflags)"),
           (b"compare.eq(fres,fz8)",b"compare.eq(fres,fres)"),
           (b's_extra:u64 = const() {"value":8}',b's_extra:u64 = const() {"value":0}'),
           (b'b_start:u64 = const() {"value":48}',b'b_start:u64 = const() {"value":40}'),
        )
        detected=[]
        for i,(old,new) in enumerate(mutants):
            assert src.count(old)==1
            sub=d/("m"+str(i));sub.mkdir()
            mr,mv,_=build(sub,core,src.replace(old,new))
            try:compare(mr,mv,skip,find_oracle)
            except AssertionError as e:
                assert e.args[0][0] in ("atomic raw","atomic composed")
                detected.append(i)
            else:raise AssertionError(("undetected compiled mutant",i))
        print(json.dumps({**receipt,**cnt,"incumbent_native":inc,"compiled_mutants_rejected":detected,"source_sha256":base.sha(src),"no_tx":True},sort_keys=True))
if __name__=="__main__":main()
