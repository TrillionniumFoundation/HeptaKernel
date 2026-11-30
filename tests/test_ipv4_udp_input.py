#!/usr/bin/env python3
"""Native HIA tests for an isolated IPv4 UDP payload-view planner."""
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
SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/ipv4_udp_input.hepta"


def fixture(rng, hwords, datalen, trailer=0, padding=0, flags=0, proto=17, ulen=None):
    hdr = bytearray(rng.randbytes(4 * hwords))
    hdr[0] = 0x40 | hwords
    hdr[9] = proto
    hdr[10:12] = b"\x00\x00"
    iplen = len(hdr) + 8 + datalen + trailer
    struct.pack_into(">H", hdr, 2, iplen)
    struct.pack_into(">H", hdr, 6, flags)
    struct.pack_into(">H", hdr, 10, sum_words(hdr) ^ 0xffff)
    udp = struct.pack(">4H", 100, 200, 8+datalen if ulen is None else ulen, 0)
    return bytes(hdr) + udp + rng.randbytes(datalen + trailer + padding)


def exercise(f):
    rng = random.Random(11302026)
    passed = refused = 0
    def expect(packet, expected):
        nonlocal passed, refused
        result = call(f, packet)
        assert result == expected, ("packet view mismatch", expected, result)
        if expected == BAD:
            refused += 1
        else:
            passed += 1
    for width in range(5, 16):
        for size in (0, 1, 2, 7, 63, 512, 1480, 4095, 65535-4*width-8):
            for i in range(12):
                room = 65535-4*width-8-size
                trailer = min(room, i)
                padding = min(room-trailer, i//2)
                raw = fixture(rng, width, size, trailer, padding, (i%2)*0x4000)
                expect(raw, size << 16 | (4*width+8))
                expect(raw[:len(raw)-padding-trailer-1], BAD)
                corrupt = bytearray(raw)
                corrupt[10] ^= 1
                expect(corrupt, BAD)
    for n in range(28):
        expect(b'X'*n, BAD)
    expect(b'X'*65536, BAD)
    for bad_flags in (1, 8191, 8192, 32768, 65535):
        expect(fixture(rng, 5, 9, flags=bad_flags), BAD)
    for bad_udp in (0, 1, 7, 18, 65535):
        expect(fixture(rng, 5, 9, ulen=bad_udp), BAD)
    for bad_proto in (0, 1, 6, 58, 255):
        expect(fixture(rng, 5, 9, proto=bad_proto), BAD)
    for ihl in range(5):
        b = bytearray(fixture(rng, 5, 0))
        b[0] = 0x40 | ihl
        expect(b, BAD)
    for version in (0, 1, 5, 6, 15):
        b = bytearray(fixture(rng, 5, 0))
        b[0] = version << 4 | 5
        expect(b, BAD)
    return {"valid":passed,"refused":refused}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--compiler", type=pathlib.Path, required=True)
    compiler = p.parse_args().compiler.resolve()
    if sha(compiler.read_bytes()) != COMPILER:
        raise ValueError("compiler lock mismatch")
    source = SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as scratch:
        tmp = pathlib.Path(scratch)
        f, obj, text = build(tmp, compiler, source, "udp")
        stats = exercise(f)
        mutants = ((b"compare.eq(folded,mask16)",b"compare.eq(folded,folded)"),
                   (b'{"value":49151}',b'{"value":16384}'),
                   (b"compare.le(length0,cap0)",b"compare.le(length0,length0)"),
                   (b"int.add.wrap(h4,eight4)",b"int.sub.wrap(h4,eight4)"))
        for k,(old,new) in enumerate(mutants):
            assert source.count(old)==1
            mutant,_,_ = build(tmp,compiler,source.replace(old,new),f"mutant_{k}")
            try:
                exercise(mutant)
            except AssertionError as e:
                assert isinstance(e.args[0],tuple) and e.args[0][0] == "packet view mismatch"
            else:
                raise ValueError(f"mutation {k} escaped")
    print(json.dumps({"stats":stats,"mutants_rejected":len(mutants),"source_sha":sha(source),
                      "object_sha":obj,"text_sha":text,"compiler":COMPILER,
                      "linux_full_acceptance":"HOLD","actual_packet_io":False},sort_keys=True))


if __name__ == "__main__":
    main()
