#!/usr/bin/env python3
"""Bounded IPv6 TCP payload view, tested against independent byte-level sums."""
import argparse
import ctypes
import json
import mmap
import os
import pathlib
import random
import runpy
import struct
import tempfile

base = runpy.run_path(pathlib.Path(__file__).with_name("test_net_checksum_stream.py"))
build, call, sha, sum_words, COMPILER, BAD = (
    base[k] for k in ("build", "call", "sha", "sum_words", "COMPILER", "BAD")
)
SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/ipv6_tcp_input.hepta"

def checksum(data):
    return sum_words(data + b"\0" * (len(data) % 2)) ^ 0xffff

def resign(raw):
    out = bytearray(raw)
    n = struct.unpack_from("!H",out,4)[0]
    out[56:58] = b"\0\0"
    pseudo = bytes(out[8:40]) + struct.pack("!I3xB", n, 6)
    struct.pack_into("!H",out,56,checksum(pseudo + out[40:40+n]))
    return bytes(out)

def fixture(rng, n, words, pad=0):
    ip = bytearray(rng.randbytes(40))
    ip[0] = (ip[0]&15)|0x60
    struct.pack_into("!H",ip,4,words*4+n)
    ip[6] = 6
    tcp = bytearray(rng.randbytes(words*4))
    tcp[12] = (tcp[12]&15)|(words<<4)
    return resign(ip + tcp + rng.randbytes(n) + rng.randbytes(pad))

def exercise(f):
    rng = random.Random(612012027)
    stats = {"valid":0,"refused":0}
    def expect(raw,expected):
        got = call(f, raw)
        assert got == expected, ("tcp view mismatch",expected,got)
        stats["refused" if expected==BAD else "valid"] += 1
    for words in range(5,16):
        for n in (0,1,2,3,7,31,512,1232,4095,65535-words*4):
            for _ in range(3):
                pad = min(65535-words*4-n,rng.randrange(9))
                raw = fixture(rng,n,words,pad)
                expected = (n<<16)|(40+words*4)
                expect(raw,expected)
                expect(raw[:39+words*4+n],BAD)
                for off in (8,23,24,39,40,43,44,48,53,55,56,57,39+words*4+n):
                    bad = bytearray(raw)
                    bad[off]^=1
                    expect(bad,BAD)
                if pad:
                    changed = bytearray(raw)
                    changed[-1]^=1
                    expect(changed,expected)
    raw = fixture(rng,0,5)
    for v in (0,4,5,7,15):
        b=bytearray(raw);b[0]=(b[0]&15)|(v<<4);expect(b,BAD)
    for nh in (0,17,43,44,50,51,58,59,60,255):
        b=bytearray(raw);b[6]=nh;expect(b,BAD)
    for w in tuple(range(5))+tuple(range(6,16)):
        b=bytearray(raw);b[52]=(b[52]&15)|(w<<4)
        # Correct checksum deliberately isolates header bounds from checksum.
        expect(resign(b),BAD)
    for n in range(60):
        expect(raw[:n],BAD)
    for declared in (0,1,19,21,65535):
        b=bytearray(raw);struct.pack_into("!H",b,4,declared)
        expect(b,BAD)
    expect(b"\0"*65576,BAD)
    # TCP does not treat wire zero as an absent checksum. Force a valid zero
    # by solving for a 16-bit payload word, then detect a corrupt version.
    b=bytearray(fixture(rng,2,5))
    b[56:58]=b"\0\0"; b[60:62]=b"\0\0"
    pseudo=bytes(b[8:40])+struct.pack("!I3xB",22,6)
    struct.pack_into("!H",b,60,checksum(pseudo+b[40:]))
    assert checksum(pseudo+b[40:])==0
    expect(b,2<<16|60)
    b[61]^=1
    expect(b,BAD)
    return stats

def guard_probe(f, raw, expected, right):
    # A real inaccessible page on each side of the read-only packet. The
    # unused writable ABI arguments also point at inaccessible storage.
    pid=os.fork()
    if pid==0:
        try:
            page=mmap.PAGESIZE
            mem=mmap.mmap(-1,3*page)
            addr=ctypes.addressof(ctypes.c_char.from_buffer(mem))
            pos=addr+2*page-len(raw) if right else addr+page
            ctypes.memmove(pos,bytes(raw),len(raw))
            protect=ctypes.CDLL(None,use_errno=True).mprotect
            protect.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
            protect.restype=ctypes.c_int
            for off,mode in ((0,0),(page,1),(2*page,0)):
                assert protect(addr+off,page,mode)==0
            got=f(pos,len(raw),addr,0,addr,0)
            os._exit(0 if got==expected else 1)
        except BaseException:
            os._exit(2)
    _,status=os.waitpid(pid,0)
    assert status==0,("guard page failure",len(raw),right,status)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--compiler",type=pathlib.Path,required=True)
    compiler=p.parse_args().compiler.resolve()
    assert sha(compiler.read_bytes())==COMPILER
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch)
        f,obj,text=build(tmp,compiler,source,"tcp6")
        stats=exercise(f)
        rng=random.Random(612012028)
        for raw,expected in ((fixture(rng,1,15),1<<16|100),
                             (fixture(rng,0,5)[:-1],BAD)):
            for right in (False,True):
                guard_probe(f,raw,expected,right)
        mutants=(
          (b"compare.eq(v,six)",b"compare.eq(v,v)"),
          (b"compare.eq(nh,tcp)",b"compare.eq(nh,nh)"),
          (b"compare.le(l_five,l_words)",b"compare.le(l_words,l_words)"),
          (b"compare.le(l_hdr,l_size)",b"compare.le(l_size,l_size)"),
          (b'{"value":8}\n  branch l_valid',b'{"value":24}\n  branch l_valid'),
          (b"compare.eq(uv_value,uv_mask)",b"compare.eq(uv_value,uv_value)"),
          (b"int.shl.checked(uo_wide,uo_shift)",b"int.shr.checked(uo_wide,uo_shift)"),
          (b"int.add.wrap(h4,header4)",b"int.sub.wrap(h4,header4)"))
        for k,(old,new) in enumerate(mutants):
            assert source.count(old)==1,k
            bad,_,_=build(tmp,compiler,source.replace(old,new),f"mutant_{k}")
            try:
                exercise(bad)
            except AssertionError as e:
                assert isinstance(e.args[0],tuple) and e.args[0][0]=="tcp view mismatch",e
            else:
                raise AssertionError(f"mutant {k} survived")
    print(json.dumps({"stats":stats,"mutants_rejected":len(mutants),"guard_probes":4,
                      "source_sha":sha(source),"object_sha":obj,"text_sha":text,"compiler":COMPILER,
                      "linux_full_acceptance":"HOLD","actual_packet_io":False},sort_keys=True))

if __name__=="__main__":
    main()
