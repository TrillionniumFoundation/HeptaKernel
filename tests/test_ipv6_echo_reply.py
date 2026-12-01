#!/usr/bin/env python3
"""Independent full-checksum oracle for the bounded native ICMPv6 reply builder."""
import argparse
import ctypes
import json
import pathlib
import random
import runpy
import struct
import tempfile

parent = runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_echo_input.py"))
build, sha, COMPILER, BAD, fixture, recalc, checksum = (
    parent[k] for k in ("build","sha","COMPILER","BAD","fixture","recalc","checksum")
)
SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/ipv6_echo_reply.hepta"

def invoke(f, raw, capacity):
    inp = ctypes.create_string_buffer(b"I"+raw+b"J")
    out = ctypes.create_string_buffer(b"L"+b"\xa5"*capacity+b"R")
    state = ctypes.create_string_buffer(b"STATE-GUARD")
    old_in, old_out, old_state = inp.raw, out.raw, state.raw
    result = f(ctypes.addressof(inp)+1,len(raw),ctypes.addressof(out)+1,capacity,state,11)
    assert inp.raw == old_in and state.raw == old_state, "input or state changed"
    assert out.raw[:1] == old_out[:1] and out.raw[capacity+1:] == old_out[capacity+1:], "output boundary changed"
    return result, out.raw[1:capacity+1]

def oracle(raw, capacity):
    if not 48 <= len(raw) <= 65575 or raw[0]>>4 != 6 or raw[6]!=58:
        return BAD, b"\xa5"*capacity
    n = struct.unpack_from("!H",raw,4)[0]
    end = 40+n
    if n<8 or end>len(raw) or end>capacity or raw[40:42] != b"\x80\x00":
        return BAD, b"\xa5"*capacity
    if any(x[0]==255 or not any(x) for x in (raw[8:24],raw[24:40])):
        return BAD, b"\xa5"*capacity
    pseudo=raw[8:40]+struct.pack("!I3xB",n,58)
    if checksum(pseudo+raw[40:end]) != 0:
        return BAD, b"\xa5"*capacity
    reply=bytearray(raw[:end])
    reply[:4]=b"\x60\0\0\0"
    reply[7]=64
    reply[8:24],reply[24:40]=raw[24:40],raw[8:24]
    reply[40]=129
    recalc(reply)
    assert checksum(bytes(reply[8:40])+struct.pack("!I3xB",n,58)+reply[40:]) == 0
    return end, bytes(reply)+b"\xa5"*(capacity-end)

def normalized(rng,n,pad=0):
    p=fixture(rng,n,128,pad)
    p[8]=0x20
    p[24]=0x20
    recalc(p)
    return p

def exercise(f):
    rng=random.Random(202612011218)
    stats={"accepted":0,"refused":0}
    def check(raw,cap):
        raw=bytes(raw)
        want=oracle(raw,cap)
        got=invoke(f,raw,cap)
        assert got==want, ("reply mismatch",len(raw),cap,got[0],want[0])
        stats["refused" if want[0]==BAD else "accepted"] += 1
    for n in (0,1,2,3,7,8,31,63,511,1232,1452,4095,65526,65527):
        for _ in range(8):
            pad=min(65527-n,rng.randrange(8))
            p=normalized(rng,n,pad)
            end=48+n
            check(p,end)
            check(p,end+11)
            check(p,end-1)
            check(p[:end-1],end)
            for off in (8,23,24,39,42,43,44,46,end-1):
                q=bytearray(p);q[off]^=1
                check(q,end)
            if pad:
                q=bytearray(p);q[-1]^=1
                check(q,end)
    p=normalized(rng,9)
    for t in (0,127,129,135,255):
        q=bytearray(p);q[40]=t;recalc(q);check(q,80)
    for code in (1,255):
        q=bytearray(p);q[41]=code;recalc(q);check(q,80)
    for off in (8,24):
        q=bytearray(p);q[off:off+16]=bytes(16);recalc(q);check(q,80)
        q=bytearray(p);q[off]=255;recalc(q);check(q,80)
    for n in range(48): check(p[:n],80)
    check(normalized(rng,65527)+b"X",65576)
    # Manufacture exact old checksums 0, 0x0100, and 0xffff-equivalent
    # using a final payload word and independently recomputed checksum.
    for old in (0,1,255,256,257,65534):
        q=normalized(rng,2)
        q[42:44]=b"\0\0";q[48:50]=b"\0\0"
        pseudo=bytes(q[8:40])+struct.pack("!I3xB",10,58)
        needed=checksum(pseudo+q[40:])
        word=(needed-old)%65535
        struct.pack_into("!H",q,48,word)
        recalc(q)
        assert struct.unpack_from("!H",q,42)[0]==old
        check(q,50)
        if old==0:
            q[42:44]=b"\xff\xff";check(q,50)
    return stats

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--compiler",type=pathlib.Path,required=True)
    compiler=p.parse_args().compiler.resolve()
    assert sha(compiler.read_bytes())==COMPILER
    source=SOURCE.read_bytes()
    parent_source=SOURCE.with_name("ipv6_echo_input.hepta").read_bytes()
    # No rewritten ingress implementation is accepted.
    assert source.endswith(parent_source.split(b"\n",1)[1])
    with tempfile.TemporaryDirectory() as temp:
        d=pathlib.Path(temp)
        f,obj,text=build(d,compiler,source,"reply")
        stats=exercise(f)
        mutants=(
          (b"compare.eq(r_type,r_req)",b"compare.eq(r_type,r_type)"),
          (b"bool.and(r_src,r_dst)",b"bool.or(r_src,r_dst)"),
          (b"compare.ne(first,multi)",b"compare.eq(first,first)"),
          (b"compare.ne(f_or,f_zero)",b"compare.eq(f_or,f_or)"),
          (b"compare.le(c_total,c_len)",b"compare.lt(c_len,c_len)"),
          (b"buffer.store(sb_reply,sb_src,sb_d)",b"buffer.store(sb_reply,sb_src,sb_s)"),
          (b'k_delta:u64 = const() {"value":256}',b'k_delta:u64 = const() {"value":0}'),
          (b'h_hop:u8 = const() {"value":64}',b'h_hop:u8 = const() {"value":63}'),
          (b"buffer.store(cb_reply,cb_i,cb_value)",b"buffer.store(cb_reply,cb_i,cb_zero)"),
        )
        # Use an actual zero byte for the final copy mutant, not an undefined SSA.
        for i,(old,new) in enumerate(mutants):
            assert source.count(old)==1
            altered=source.replace(old,new)
            if i==len(mutants)-1:
                altered=altered.replace(b"  _ = buffer.store(cb_reply,cb_i,cb_zero)",b'  cb_zero:u8 = const() {"value":0}\n  _ = buffer.store(cb_reply,cb_i,cb_zero)')
            bad,_,_=build(d,compiler,altered,f"mutant{i}")
            try:
                exercise(bad)
            except AssertionError as e:
                assert isinstance(e.args[0],tuple) and e.args[0][0]=="reply mismatch",e
            else:
                raise AssertionError(f"mutant {i} survived")
    print(json.dumps({"stats":stats,"mutants_rejected":len(mutants),"source_sha":sha(source),
                      "object_sha":obj,"text_sha":text,"compiler":COMPILER,
                      "linux_full_acceptance":"HOLD","actual_packet_io":False},sort_keys=True))
if __name__=="__main__":
    main()
