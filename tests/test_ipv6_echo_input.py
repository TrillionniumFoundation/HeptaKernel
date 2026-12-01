#!/usr/bin/env python3
"""Independent native ICMPv6 echo input oracle; no NIC/socket claims."""
import argparse
import json
import pathlib
import random
import runpy
import struct
import tempfile

base = runpy.run_path(pathlib.Path(__file__).with_name("test_net_checksum_stream.py"))
build, call, sha, sum_words, COMPILER, BAD = (
    base[k] for k in ("build", "call", "sha", "sum_words", "COMPILER", "BAD")
)
SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/ipv6_echo_input.hepta"

def checksum(data):
    return sum_words(data + b"\0" * (len(data) % 2)) ^ 0xffff

def recalc(raw):
    length = struct.unpack_from("!H", raw, 4)[0]
    raw[42:44] = b"\0\0"
    pseudo = bytes(raw[8:40]) + struct.pack("!I3xB", length, 58)
    struct.pack_into("!H",raw,42,checksum(pseudo + raw[40:40+length]))

def fixture(rng, n, typ, pad=0):
    hdr = bytearray(rng.randbytes(40))
    hdr[0] = (hdr[0] & 15) | 0x60
    struct.pack_into("!H", hdr, 4, n + 8)
    hdr[6] = 58
    raw = hdr + bytearray(struct.pack("!BBHHH",typ,0,0,rng.randrange(65536),rng.randrange(65536))) + rng.randbytes(n) + rng.randbytes(pad)
    recalc(raw)
    return raw

def exercise(f):
    rng = random.Random(612012027)
    stats = {"valid":0,"refused":0}
    def expect(raw, expected):
        got = call(f, bytes(raw))
        assert got == expected, ("echo view mismatch", expected, got)
        stats["refused" if expected == BAD else "valid"] += 1
    for typ in (128,129):
        for n in (0,1,2,3,7,8,31,63,511,512,1232,1452,4095,65526,65527):
            for _ in range(6):
                pad = min(65527-n, rng.randrange(13))
                raw = fixture(rng,n,typ,pad)
                expected = (n << 16) | 48
                expect(raw,expected)
                expect(raw[:47+n],BAD)
                for off in (8,23,24,39,42,43,44,45,46,47,47+n):
                    mutated = bytearray(raw)
                    mutated[off] ^= 1
                    expect(mutated,BAD)
                if pad:
                    padding = bytearray(raw)
                    padding[-1] ^= 1
                    expect(padding,expected)
    raw = fixture(rng,7,128)
    for next_header in (0,6,17,43,44,50,51,59,60,255):
        wrong = bytearray(raw)
        wrong[6] = next_header
        expect(wrong,BAD)
    for v in (0,4,5,7,15):
        wrong = bytearray(raw)
        wrong[0] = (wrong[0]&15) | v<<4
        expect(wrong,BAD)
    # Independently valid checksums on unsupported message types and codes.
    for typ in (0,1,2,3,4,127,130,131,135,136,255):
        wrong = bytearray(raw)
        wrong[40] = typ
        recalc(wrong)
        expect(wrong,BAD)
    for code in (1,2,127,255):
        wrong = bytearray(raw)
        wrong[41] = code
        recalc(wrong)
        expect(wrong,BAD)
    for n in (0,1,7,8,14,16,65535):
        wrong = bytearray(raw)
        struct.pack_into("!H",wrong,4,n)
        expect(wrong,BAD)
    for n in range(48):
        expect(raw[:n],BAD)
    expect(b"\0"*65576,BAD)
    # Valid pseudo-header checksum, but the declared ICMP length excludes
    # part of the eight-byte echo header; trailing capture padding is not data.
    for n in (4,5,6,7):
        wrong = bytearray(raw)
        struct.pack_into("!H",wrong,4,n)
        recalc(wrong)
        expect(wrong,BAD)
    # A valid maximal datagram plus padding outside the bounded capture.
    expect(fixture(rng,65527,128)+b"X",BAD)
    # Unlike UDP, an ICMPv6 computed checksum of zero is legal.
    z = fixture(rng,2,129)
    z[42:44] = b"\0\0"
    z[48:50] = b"\0\0"
    pseudo = bytes(z[8:40])+struct.pack("!I3xB",10,58)
    struct.pack_into("!H",z,48,checksum(pseudo+z[40:]))
    assert checksum(pseudo+z[40:]) == 0
    expect(z,2<<16|48)
    z[49] ^= 1
    expect(z,BAD)
    return stats

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--compiler", type=pathlib.Path, required=True)
    compiler=p.parse_args().compiler.resolve()
    assert sha(compiler.read_bytes()) == COMPILER
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch)
        f,obj,text=build(tmp,compiler,source,"echo")
        stats=exercise(f)
        mutants=(
          (b"compare.le(n,cap)",b"compare.le(n,n)"),
          (b"compare.le(s_min,s_size)",b"compare.le(s_size,s_size)"),
          (b"compare.eq(v,six)",b"compare.eq(v,v)"),
          (b"compare.eq(nh,icmp)",b"compare.eq(nh,nh)"),
          (b"bool.or(l_is_req,l_is_rep)",b"bool.and(l_is_req,l_is_rep)"),
          (b"compare.eq(l_type,l_req)",b"compare.eq(l_type,l_type)"),
          (b"compare.eq(l_code,l_zero)",b"compare.eq(l_code,l_code)"),
          (b'{"value":8}\n  branch l_valid',b'{"value":24}\n  branch l_valid'),
          (b"compare.eq(uv_value,uv_mask)",b"compare.eq(uv_value,uv_value)"),
          (b"int.shl.checked(uo_wide,uo_shift)",b"int.shr.checked(uo_wide,uo_shift)"),
          (b"int.add.wrap(h4,eight4)",b"int.sub.wrap(h4,eight4)"))
        for k,(old,new) in enumerate(mutants):
            assert source.count(old)==1, k
            bad,_,_=build(tmp,compiler,source.replace(old,new),f"mutant_{k}")
            try:
                exercise(bad)
            except AssertionError as e:
                assert isinstance(e.args[0],tuple) and e.args[0][0]=="echo view mismatch"
            else:
                raise AssertionError(f"mutant {k} survived")
    print(json.dumps({"stats":stats,"mutants_rejected":len(mutants),"source_sha":sha(source),
                      "object_sha":obj,"text_sha":text,"compiler":COMPILER,
                      "linux_full_acceptance":"HOLD","actual_packet_io":False},sort_keys=True))
if __name__=="__main__":
    main()
