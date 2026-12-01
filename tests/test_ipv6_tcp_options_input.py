#!/usr/bin/env python3
"""Native IPv6 TCP TLV admission; independent byte parser and targeted mutants."""
import argparse
import json
import pathlib
import random
import runpy
import tempfile

base = runpy.run_path(pathlib.Path(__file__).with_name("test_ipv6_tcp_input.py"))
build, call, sha, COMPILER, BAD, fixture, resign, guard_probe = (
    base[k] for k in ("build","call","sha","COMPILER","BAD","fixture","resign","guard_probe")
)
SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/ipv6_tcp_options_input.hepta"

def option_oracle(options):
    offset = 0
    known = {2:{4},3:{3},4:{2},5:{10,18,26,34},8:{10}}
    while offset < len(options):
        kind = options[offset]
        if kind == 0:
            return not any(options[offset:])
        if kind == 1:
            offset += 1
            continue
        remaining = options[offset:]
        if len(remaining) < 2:
            return False
        length = remaining[1]
        if not 2 <= length <= len(remaining):
            return False
        if kind in known and length not in known[kind]:
            return False
        offset += length
    return True

def packet(rng, opts, payload=0, pad=0):
    assert len(opts)%4==0 and len(opts)<=40
    raw = bytearray(fixture(rng,payload,5+len(opts)//4,pad))
    raw[60:60+len(opts)] = opts
    return resign(raw)

def exercise(f):
    rng = random.Random(20261201)
    stats = {"accepted":0,"refused":0,"checksum_refused":0}
    def check(opts,payload=0,pad=0):
        wire = packet(rng,opts,payload,pad)
        expected = (payload<<16)|(60+len(opts)) if option_oracle(opts) else BAD
        got = call(f,wire)
        assert got==expected, ("option view mismatch",opts.hex(),expected,got)
        stats["refused" if expected==BAD else "accepted"] += 1
        return wire,expected
    for length in range(0,41,4):
        for payload in (0,1,2,31):
            check(bytes(length),payload)
            check(bytes([1])*length,payload,3)
        if length:
            for j in range(length):
                x=bytearray(length)
                x[:j]=bytes([1])*j
                x[j]=254
                check(bytes(x),3)
    # Every TLV kind and all lengths around the maximum option extent.
    # Fill the remainder with NOP; data bytes are arbitrary and may themselves
    # look like options. This validates length-based skipping, not byte scanning.
    for kind in range(2,256):
        for length in range(43):
            x=bytearray([1]*40)
            x[0:2]=bytes((kind,length))
            if 2<=length<=40:
                x[2:length]=rng.randbytes(length-2)
            check(bytes(x),length%3)
    # Every location of EOL with a later nonzero padding byte.
    for eol in range(40):
        for nonzero in range(eol+1,40):
            x=bytearray(40)
            x[:eol]=bytes([1])*eol
            x[nonzero]=1
            check(bytes(x))
    # Multiple valid TLVs and maximum odd/even data extents.
    known=bytes.fromhex("020405b4030307040201080a000000010000000201")
    known += bytes([1])*((-len(known))%4)
    for n in (0,1,65535-20-len(known),65534-20-len(known)):
        raw,expected=check(known,n)
        assert expected!=BAD
        b=bytearray(raw); b[56]^=1
        assert call(f,bytes(b))==BAD
        stats["checksum_refused"]+=1
    # Random independently parsed options (not restricted to valid TLVs).
    for _ in range(500):
        opts=rng.randbytes(rng.randrange(11)*4)
        check(opts,rng.randrange(9),rng.randrange(4))
    return stats

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",type=pathlib.Path,required=True)
    compiler=ap.parse_args().compiler.resolve()
    assert sha(compiler.read_bytes())==COMPILER
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as scratch:
        tmp=pathlib.Path(scratch)
        f,obj,txt=build(tmp,compiler,source,"options")
        stats=exercise(f)
        rng=random.Random(20261202)
        guards=[(bytes([1])*40,0),(bytes([1,1,1,254]),0),(bytes([0,1,0,0]),0)]
        for opts,n in guards:
            raw=packet(rng,opts,n)
            expected=(n<<16)|(60+len(opts)) if option_oracle(opts) else BAD
            for right in (False,True):
                guard_probe(f,raw,expected,right)
        # Each mutation is an independently compiled source. Every ordinary
        # counterexample has a valid checksum; malformed TLVs must be refused.
        mutants=(
          (b"compare.le(two,lv)",b"compare.le(lv,lv)",bytes([254,1,1,1])),
          (b"compare.le(next_at,re)",b"compare.le(re,re)",bytes([254,5,1,1])),
          (b"compare.eq(pb,zero)",b"compare.eq(pb,pb)",bytes([0,1,0,0])),
          (b"compare.eq(nk,one)",b"compare.eq(nk,nk)",bytes([254,1,1,1])),
          (b"compare.eq(mn,four)",b"compare.eq(mn,mn)",bytes([2,2,1,1])),
          (b"compare.eq(wln,three)",b"compare.eq(wln,wln)",bytes([3,2,1,1])),
          (b"compare.eq(spn,two)",b"compare.eq(spn,spn)",bytes([4,3,1,1])),
          (b"compare.le(ten,sl)",b"compare.le(sl,sl)",bytes([5,2,1,1])),
          (b"compare.eq(rem,zero)",b"compare.eq(rem,rem)",bytes([5,11])+bytes(9)+bytes([1])),
          (b"compare.eq(tln,tten)",b"compare.eq(tln,tln)",bytes([8,2,1,1])),
        )
        for i,(old,new,opts) in enumerate(mutants):
            assert source.count(old)==1
            assert not option_oracle(opts)
            raw=packet(rng,opts,1)
            mf,_,_=build(tmp,compiler,source.replace(old,new),f"mutant_{i}")
            assert call(mf,raw)!=BAD,("mutant survived",i)
        old=b"compare.lt(la,le)"
        assert source.count(old)==1
        mf,_,_=build(tmp,compiler,source.replace(old,b"compare.le(la,le)"),"missing_length")
        raw=packet(rng,bytes([1,1,1,254]))
        try:
            guard_probe(mf,raw,BAD,True)
        except AssertionError as e:
            assert e.args[0][0]=="guard page failure"
        else:
            raise AssertionError("missing length guard mutant survived")
    print(json.dumps({"stats":stats,"mutants_rejected":len(mutants)+1,"guard_probes":6,
        "source_sha":sha(source),"object_sha":obj,"text_sha":txt,"compiler":COMPILER,
        "linux_full_acceptance":"HOLD","actual_packet_io":False},sort_keys=True))

if __name__=="__main__":
    main()

