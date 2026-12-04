#!/usr/bin/env python3
"""Bounded, unextended IPv6 UDP input: independent network-order oracle."""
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
SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/ipv6_udp_input.hepta"

def checksum(data):
    return sum_words(data + b"\0" * (len(data) % 2)) ^ 0xffff

def fixture(rng, n, pad=0):
    hdr = bytearray(rng.randbytes(40))
    hdr[0] = (hdr[0] & 15) | 0x60
    struct.pack_into("!H", hdr, 4, n + 8)
    hdr[6] = 17
    udp = bytearray(struct.pack("!4H", rng.randrange(65536), rng.randrange(65536), n+8, 0))
    payload = rng.randbytes(n)
    pseudo = bytes(hdr[8:40]) + struct.pack("!I3xB", n+8,17)
    struct.pack_into("!H", udp, 6, checksum(pseudo + udp + payload) or 0xffff)
    return bytes(hdr + udp + payload) + rng.randbytes(pad)

def exercise(f):
    rng = random.Random(612012026)
    stats = {"valid":0,"refused":0}
    def expect(raw, expected):
        got = call(f, raw)
        assert got == expected, ("ipv6 view mismatch", expected, got)
        stats["refused" if expected == BAD else "valid"] += 1
    for n in (0,1,2,3,7,8,31,63,511,512,1232,1452,4095,65526,65527):
        for _ in range(12):
            pad = min(65527-n, rng.randrange(13))
            raw = fixture(rng,n,pad)
            expected = (n << 16) | 48
            expect(raw,expected)
            expect(raw[:47+n],BAD)
            for off in (8,23,24,39,40,43,46,47,47+n):
                mutated = bytearray(raw)
                mutated[off] ^= 1
                expect(mutated,BAD)
            absent = bytearray(raw)
            absent[46:48] = b"\0\0"
            expect(absent,BAD)
            if pad:
                padding = bytearray(raw)
                padding[-1] ^= 1
                expect(padding,expected)
    raw = fixture(rng,7)
    for next_header in (0,6,43,44,50,51,58,59,60,255):
        wrong = bytearray(raw)
        wrong[6] = next_header
        expect(wrong,BAD)
    for v in (0,4,5,7,15):
        wrong = bytearray(raw)
        wrong[0] = (wrong[0]&15) | v<<4
        expect(wrong,BAD)
    for n in (0,1,7,8,14,16,65535):
        wrong = bytearray(raw)
        struct.pack_into("!H",wrong,4,n)
        expect(wrong,BAD)
        wrong = bytearray(raw)
        struct.pack_into("!H",wrong,44,n)
        expect(wrong,BAD)
    # Recompute a valid checksum over the declared IPv6 payload but
    # deliberately encode a different UDP length. A checksum-only mutant
    # must not accept the inconsistent length.
    badlen = bytearray(raw)
    struct.pack_into("!H",badlen,44,14)
    badlen[46:48] = b"\0\0"
    pseudo = bytes(badlen[8:40])+struct.pack("!I3xB",15,17)
    struct.pack_into("!H",badlen,46,checksum(pseudo+badlen[40:]) or 0xffff)
    expect(badlen,BAD)
    for n in range(48):
        expect(raw[:n],BAD)
    expect(b"\0"*65576,BAD)
    # RFC 8200 mandatory checksum, including zero-result wire encoding ffff.
    z = bytearray(fixture(rng,2))
    z[46:48] = b"\0\0"
    z[48:50] = b"\0\0"
    pseudo = bytes(z[8:40])+struct.pack("!I3xB",10,17)
    struct.pack_into("!H",z,48,checksum(pseudo+z[40:]))
    assert checksum(pseudo+z[40:]) == 0
    expect(z,BAD)
    z[46:48] = b"\xff\xff"
    expect(z,2<<16|48)
    return stats

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--compiler", type=pathlib.Path, required=True)
    compiler=p.parse_args().compiler.resolve()
    assert sha(compiler.read_bytes()) == COMPILER
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch)
        f,obj,text=build(tmp,compiler,source,"ipv6")
        stats=exercise(f)
        mutants=(
          (b"compare.eq(v,six)",b"compare.eq(v,v)"),
          (b"compare.eq(nh,udp)",b"compare.eq(nh,nh)"),
          (b"compare.eq(l_wire,l_size)",b"compare.eq(l_wire,l_wire)"),
          (b"compare.ne(l_ck,l_zero)",b"compare.eq(l_ck,l_ck)"),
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
                assert isinstance(e.args[0],tuple) and e.args[0][0]=="ipv6 view mismatch"
            else:
                raise AssertionError(f"mutant {k} survived")
    print(json.dumps({"stats":stats,"mutants_rejected":len(mutants),"source_sha":sha(source),
                      "object_sha":obj,"text_sha":text,"compiler":COMPILER,
                      "linux_full_acceptance":"HOLD","actual_packet_io":False},sort_keys=True))

if __name__=="__main__":
    main()
