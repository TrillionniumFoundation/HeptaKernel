#!/usr/bin/env python3
"""Actual metadata gate -> unchanged direct UDP validator. No packet transmission."""
import argparse
import ctypes
import json
from pathlib import Path
import random
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base
import test_net_ipv6_exthdr_inspect as inspect
import test_net_ipv6_exthdr_qemu as qemu

ROOT=base.ROOT
GATE=ROOT/"src/net_ipv6_dispatch_gate.hepta"
UDP=ROOT/"src/ipv6_udp_input.hepta"
ADAPTER=ROOT/"arch/x86_64/net_ipv6_ext_dispatch.S"
UDP_LOCK="f778b69421ea8085e5a5ef793c68257747804d17cb8095ba439b3fa8f19c0f1c"

def gate_class(p,off,meta):
    if off==base.ABI_BAD:return 7
    if off==base.C_BAD:return 6
    end=40+int.from_bytes(p[4:6],"big")
    if not 40<=off<=end:return 5
    nh=meta[0];frag=int.from_bytes(meta[1:3],"big")
    if frag&6:return 5
    if nh==44:return 2 if (frag&0xfff8) and off+8<=end else 5
    if frag&1:return 3
    if nh==p[6]==17 and off==40 and frag==0:return 0 if end>=48 else 5
    if p[6]==44 and nh==17 and off==48 and frag==0:
        return 1 if end>=56 and p[41]==0 else 5
    return 4

def checksum(b):
    if len(b)%2:b+=b"\0"
    s=sum(struct.unpack("!"+str(len(b)//2)+"H",b))
    while s>>16:s=(s&65535)+(s>>16)
    return s^65535

def valid_udp(p):
    total=int.from_bytes(p[4:6],"big")
    if total<8 or len(p)<40+total or p[6]!=17:return base.C_BAD
    if int.from_bytes(p[44:46],"big")!=total or p[46:48]==b"\0\0":return base.C_BAD
    udp=p[40:40+total]
    if checksum(p[8:40]+struct.pack("!I3xB",total,17)+udp)!=0:return base.C_BAD
    return ((total-8)<<16)|48

def expected(oracle,frame,cap,state=0):
    n=inspect.admitted(frame,cap,state)
    if n is None:return base.ABI_BAD,b"\xa5"*cap
    p=frame[14:n]
    off,meta=inspect.raw_expected(oracle,p,3)
    cls=gate_class(p,off,meta)
    result=valid_udp(p) if cls==0 else base.C_BAD
    return result,struct.pack("<I",off)+meta+bytes((cls,))+b"\xa5"*(cap-8)

def build(d,core,gate_blob=None):
    assert base.sha(UDP.read_bytes())==UDP_LOCK
    assert base.sha(inspect.ADMIT.read_bytes())==inspect.ADMIT_SHA
    sources=[
        ("ether",inspect.ADMIT.read_bytes(),"eth_admit"),
        ("raw",inspect.RAW.read_bytes(),"ipv6_exthdr_datagram"),
        ("gate",gate_blob if gate_blob is not None else GATE.read_bytes(),"ipv6_dispatch_gate"),
        ("udp",UDP.read_bytes(),"ipv6_udp_input"),
    ]
    native=[qemu.subject(d,label,core,src,{"f0":name}) for label,src,name in sources]
    adapter=d/"adapter.o"
    base.cmd("cc","-c","-o",str(adapter),str(ADAPTER))
    so=d/"dispatch.so"
    base.cmd("ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(so),str(adapter),*(str(x[0]) for x in native))
    lib=ctypes.CDLL(str(so))
    for _,text,name,offset in native:
        address=ctypes.cast(getattr(lib,name),ctypes.c_void_p).value-offset
        assert ctypes.string_at(address,len(text))==text
    return inspect.configure(lib.net_ipv6_ext_dispatch),{"shared_sha256":base.sha(so.read_bytes()),"native_text_sha256":{x[2]:base.sha(x[1]) for x in native}}

def udp_packet(payload):
    body=bytearray(struct.pack("!HHHH",1331,3771,len(payload)+8,0)+payload)
    p=inspect.make_ip(17,body)
    s=checksum(p[8:40]+struct.pack("!I3xB",len(body),17)+bytes(body))
    struct.pack_into("!H",body,6,s or 65535)
    return inspect.make_ip(17,body)

def traffic():
    rng=random.Random(0x9122411)
    for size in (0,1,2,7,8,15,31,63,127,255,511,1023,1456):
        for _ in range(10):
            p=udp_packet(rng.randbytes(size))
            yield inspect.make_frame(p)
            yield inspect.make_frame(p+b"\xa5"*min(3,1456-size))
            for i in (44,45,46,47,len(p)-1):
                q=bytearray(p);q[i]^=1
                yield inspect.make_frame(q)
            for frag in (0,1,2,4,6,8,9,65528,65535):
                h=bytes((17,0))+struct.pack("!H",frag)+bytes(4)
                yield inspect.make_frame(inspect.make_ip(44,h+p[40:]))
            for reserved in (1,255):
                yield inspect.make_frame(inspect.make_ip(44,bytes((17,reserved))+bytes(6)+p[40:]))
            for nh in (0,43,51,60):
                yield inspect.make_frame(inspect.make_ip(nh,bytes((17,0))+bytes(6)+p[40:]))
    for nh in (0,43,44,51,59,60,17,50,255):
        for n in range(0,24):
            p=inspect.make_ip(nh,rng.randbytes(n),padding=b"\xaa"*12)
            yield inspect.make_frame(p)
    for _ in range(15000):
        nh=rng.choice((0,43,44,51,59,60,17,50,255))
        k=rng.randrange(0,1465);n=rng.randrange(k+1)
        raw=rng.randbytes(k)
        yield inspect.make_frame(inspect.make_ip(nh,raw[:n],padding=raw[n:]))
    # Incumbent Ethernet admission does not itself check version.
    wrong=bytearray(inspect.make_frame(udp_packet(b"abc")));wrong[14]=0x40
    yield bytes(wrong)
    # A fully present non-first fragment ending at its declared boundary.
    yield inspect.make_frame(inspect.make_ip(44,bytes((17,0,0,8))+bytes(4)))

def exercise(f,oracle):
    counts={str(i):0 for i in range(8)}
    direct_pass=direct_bad=admit_bad=0
    for frame in traffic():
        cap=len(frame)+3
        want=expected(oracle,frame,cap)
        got=inspect.call(f,frame,cap)
        assert want==got,("dispatch",len(frame),want[0],got[0],want[1][:8],got[1][:8])
        if want[0]==base.ABI_BAD:admit_bad+=1
        else:
            cls=want[1][7]
            counts[str(cls)]+=1
            if cls==0:
                if want[0]==base.C_BAD:direct_bad+=1
                else:direct_pass+=1
            else:assert want[0]==base.C_BAD
    p=inspect.make_frame(udp_packet(b"abc"))
    for cap,state in ((0,0),(3,0),(61,0),(len(p)-1,0),(len(p),1),(len(p),8)):
        assert inspect.call(f,p,cap,state)==expected(oracle,p,cap,state)
    return {"classes":counts,"direct_valid_udp":direct_pass,"direct_bad_udp":direct_bad,"admission_refused":admit_bad,"guard_cases":6}

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    args=p.parse_args();core=args.compiler.resolve()
    assert base.sha(core.read_bytes())==base.COMPILER
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,_=base.build_oracle(args.linux_source,d)
        f,receipt=build(d,core)
        counts=exercise(f,oracle)
        src=GATE.read_bytes()
        mutations=(
          (b'branch direct_ok direct_extent(d_end)',b'branch is_udp direct_extent(d_end)'),
          (b'compare.le(need_end,e_end)',b'compare.lt(need_end,e_end)'),
          (b'reserved:u64 = const() {"value":6}',b'reserved:u64 = const() {"value":0}'),
        )
        detected=[]
        for i,(a,b) in enumerate(mutations):
            assert src.count(a)==1
            sub=d/("mutant"+str(i));sub.mkdir()
            mf,_=build(sub,core,src.replace(a,b))
            try:exercise(mf,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="dispatch"
                detected.append(i)
            else:raise AssertionError(("undetected compiled mutant",i))
        print(json.dumps({**receipt,**counts,"compiled_mutants_rejected":detected,"gate_source_sha256":base.sha(src),"original_udp_source_sha256":UDP_LOCK,"no_production_tx":True},sort_keys=True))

if __name__=="__main__":main()
