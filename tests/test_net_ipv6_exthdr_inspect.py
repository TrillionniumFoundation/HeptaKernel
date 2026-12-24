#!/usr/bin/env python3
"""Native owned Ethernet admission -> exact IPv6 datagram traversal; host only."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base

ROOT=base.ROOT
RAW=ROOT/"src/net_ipv6_exthdr_input.hepta"
ADMIT=ROOT/"src/net_ethernet_ipv6_admit.hepta"
ADAPTER=ROOT/"arch/x86_64/net_ipv6_exthdr_views.S"
ADMIT_SHA="cf896ba1ada96b0a8b69a8b76c31ab134fa9600e7cd345aba9f7c3046450047a"
MAC=bytes.fromhex("525400123456")
IP=bytes.fromhex("fd000000000000000000000000000002")

def configure(f):
    f.argtypes=[ctypes.c_void_p,ctypes.c_size_t]*3
    f.restype=ctypes.c_uint32
    return f

def call(f,frame,capacity,state_len=0):
    a=ctypes.create_string_buffer(b"A"+frame+b"B")
    b=ctypes.create_string_buffer(b"C"+b"\xa5"*capacity+b"D")
    s=ctypes.create_string_buffer(b"E"+b"\x99"*state_len+b"F")
    saved=(a.raw,b.raw,s.raw)
    out=f(ctypes.addressof(a)+1,len(frame),ctypes.addressof(b)+1,capacity,ctypes.addressof(s)+1,state_len)
    assert a.raw==saved[0] and s.raw==saved[2]
    assert b.raw[:1]==saved[1][:1] and b.raw[capacity+1:]==saved[1][capacity+1:]
    return out,b.raw[1:capacity+1]

def make_ip(nh,payload,padding=b"",declared=None):
    h=bytearray(40);h[0]=0x60;h[6]=nh;h[7]=64
    h[8:24]=bytes.fromhex("fd000000000000000000000000000001")
    h[24:40]=IP
    struct.pack_into("!H",h,4,len(payload) if declared is None else declared)
    return bytes(h)+payload+padding

def make_frame(ip):
    return MAC+bytes.fromhex("02540012345786dd")+ip

def raw_expected(oracle,p,capacity):
    if not 40<=len(p)<=65575 or capacity<3 or p[0]>>4!=6:
        return base.ABI_BAD,b"\xa5"*capacity
    end=40+int.from_bytes(p[4:6],"big")
    if end>len(p):return base.ABI_BAD,b"\xa5"*capacity
    r,o=base.original(oracle,p[:end],40,p[6])
    return r,o+b"\xa5"*(capacity-3)

def admitted(frame,cap,state_len):
    if not 62<=len(frame)<=1518 or cap<62 or state_len!=0:return None
    if frame[:6]!=MAC or frame[6]&1 or not any(frame[6:12]) or frame[12:14]!=b"\x86\xdd" or frame[38:54]!=IP:return None
    n=int.from_bytes(frame[18:20],"big")
    if n<8 or 54+n>len(frame) or 54+n>cap:return None
    return 54+n

def composed_expected(oracle,frame,cap,state_len):
    n=admitted(frame,cap,state_len)
    if n is None:return base.ABI_BAD,b"\xa5"*cap
    return raw_expected(oracle,frame[14:n],cap)

def compose(d,compiler,rawsrc):
    admit=ADMIT.read_bytes();assert base.sha(admit)==ADMIT_SHA
    _,_ = base.build_native(compiler,admit,d,"admit")
    _,rh = base.build_native(compiler,rawsrc,d,"datagram")
    for obj,name in (("admit","eth_admit"),("datagram","ipv6_exthdr_datagram")):
        base.cmd("objcopy","--redefine-sym","f0="+name,str(d/(obj+".o")),str(d/(obj+".renamed.o")))
    asm=d/"views.o"
    base.cmd("cc","-c","-o",str(asm),str(ADAPTER))
    shared=d/"composition.so"
    base.cmd("ld","-shared","-z","noexecstack","-Bsymbolic","-o",str(shared),str(asm),str(d/"admit.renamed.o"),str(d/"datagram.renamed.o"))
    dll=ctypes.CDLL(str(shared))
    for obj,name in (("admit","eth_admit"),("datagram","ipv6_exthdr_datagram")):
        full=(d/(obj+".objtext")).read_bytes()
        assert ctypes.string_at(ctypes.cast(getattr(dll,name),ctypes.c_void_p),len(full))==full
    return configure(dll.net_ipv6_exthdr_inspect),configure(dll.ipv6_exthdr_datagram),{
        "native_datagram":rh,
        "incumbent_admission_sha256":ADMIT_SHA,
        "composition_sha256":base.sha(shared.read_bytes()),
        "executed_admit_and_datagram_text_exact":True,
    }

def exercise(f,raw,oracle):
    counts={"raw":0,"composed":0,"admission_refusal":0,"linux_refusal":0}
    def check(p,cap=None,state_len=0):
        rawcap=3
        expected=raw_expected(oracle,p,rawcap)
        assert call(raw,p,rawcap,state_len)==expected,("raw",len(p),p[:8])
        counts["raw"]+=1
        frame=make_frame(p)
        cap=len(frame)+7 if cap is None else cap
        verify_frame(frame,cap,state_len)
    def verify_frame(frame,cap,state_len=0):
        expected=composed_expected(oracle,frame,cap,state_len)
        got=call(f,frame,cap,state_len)
        assert got==expected,("composition",len(frame),cap,state_len,got[0],expected[0])
        counts["composed"]+=1
        counts["admission_refusal"]+=expected[0]==base.ABI_BAD
        counts["linux_refusal"]+=expected[0]==base.C_BAD
    rng=random.Random(9122407)
    for nh in range(256):
        for length in (0,1,2,3,4,7,8,31,1480):
            p=make_ip(nh,rng.randbytes(length))
            check(p)
            check(p+b"\xa5"*3)
    # Complete and truncated chains: declared end excludes capture padding.
    for nh in (0,43,44,51,60):
        for count in (1,2,11,12,13,14):
            for terminal in (17,44,50,59,255):
                payload=b"".join(bytes((nh if i<count-1 else terminal,0))+b"\0"*6 for i in range(count))
                for n in range(0,len(payload)+1):
                    check(make_ip(nh,payload[:n],padding=b"\xaa"*12))
    for _ in range(10000):
        nh=rng.choice((0,43,44,51,59,60,17,50,255))
        p=rng.randbytes(rng.randrange(0,1465))
        n=rng.randrange(0,len(p)+1)
        check(make_ip(nh,p[:n],padding=p[n:]))
    p=make_ip(17,b"\0"*8)
    frame=make_frame(p)
    for at in (0,5,6,12,13,14,18,19,38,53):
        q=bytearray(frame);q[at]^=0xff
        verify_frame(bytes(q),len(frame)+8)
    for n in range(0,len(frame)):
        verify_frame(frame[:n],100)
    for cap in (0,1,2,3,61,62,len(frame)-1,len(frame),len(frame)+1):
        verify_frame(frame,cap)
    for n in (1,8):
        verify_frame(frame,len(frame),n)
    for n in range(40):
        assert call(raw,p[:n],3)==(base.ABI_BAD,b"\xa5"*3)
    for q in (make_ip(17,b"",declared=8),bytes([0x40])+p[1:],make_ip(17,bytes(65535))+b"X"):
        assert call(raw,q,3)==(base.ABI_BAD,b"\xa5"*3)
    for cap in (0,1,2):
        assert call(raw,p,cap)==(base.ABI_BAD,b"\xa5"*cap)
    return counts

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--compiler",type=Path,required=True)
    p.add_argument("--linux-source",type=Path,required=True)
    args=p.parse_args();compiler=args.compiler.resolve()
    assert base.sha(compiler.read_bytes())==base.COMPILER
    rawsrc=RAW.read_bytes()
    # Exact traversal body reuse, with only payload origin 5 -> 0.
    original=base.SOURCE.read_bytes().split(b"block loop(",1)[1]
    assert original.count(b'prefix:u64 = const() {"value":5}')==1
    assert rawsrc.split(b"block loop(",1)[1]==original.replace(b'prefix:u64 = const() {"value":5}',b'prefix:u64 = const() {"value":0}')
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp)
        oracle,original_sha=base.build_oracle(args.linux_source,d)
        f,raw,receipt=compose(d,compiler,rawsrc)
        counts=exercise(f,raw,oracle)
        mutations=(
            (b'compare.le(declared,capture)',b'compare.lt(declared,capture)'),
            # Change only declared boundary to physical capture.
            (b'loop(w,boundary,base,initial,initial,raw_cnt,frag)',b'loop(w,total,base,initial,initial,raw_cnt,frag)'),
        )
        detected=[]
        for i,(a,b) in enumerate(mutations):
            assert rawsrc.count(a)==1
            mf,_=base.build_native(compiler,rawsrc.replace(a,b),d,"raw-mutant"+str(i))
            cases=[make_ip(17,b"\0"*8),make_ip(0,b"\x11",padding=b"\x00"+b"\0"*8)]
            assert any(call(mf,q,3)!=raw_expected(oracle,q,3) for q in cases)
            detected.append(i)
        print(json.dumps({**receipt,**counts,"raw_guard_cases":46,"compiled_mutants_rejected":detected,"source_sha256":base.sha(rawsrc),"original_extraction_sha256":original_sha,"physical_nic":False},sort_keys=True))
if __name__=="__main__":
    main()
