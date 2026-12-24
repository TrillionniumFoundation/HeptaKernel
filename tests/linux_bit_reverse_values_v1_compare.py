#!/usr/bin/env python3
"""Only copied bit-value reversal. No live pointers or hardware state."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_bitrev8_value_v1","native_linux_bitrev16_value_v1","native_linux_bitrev32_value_v1","native_linux_bitrev8x4_value_v1"]
MASK=(1<<64)-1
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for n in names:
        f=getattr(lib,n);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def oracle(p):return {k:bind(p,[k+"_"+str(i) for i in range(4)]) for k in ("const","generic","public")}
def rev(x,w):
    return int(f"{x&((1<<w)-1):0{w}b}"[::-1],2)
def model(mode,x):
    if mode<3:return rev(x,(8,16,32)[mode])
    return sum(rev(x>>(i*8),8)<<(i*8) for i in range(4))
def strict_generic_defined(mode,x):
    return mode<2 or (x&(1<<(0 if mode==2 else 24)))==0
def cases():
    for i in range(256):yield 0,i
    for i in range(65536):yield 1,i
    edge={0,1,MASK,0xFFFFFFFF,0x01234567,0x76543210,0xAAAAAAAA,0x55555555,0x01010101,0x80808080}
    edge.update(1<<i for i in range(64));edge.update(MASK^(1<<i) for i in range(64))
    rng=random.Random(20261224)
    for mode in range(4):
        for x in sorted(edge):yield mode,x
        for _ in range(3000 if mode<2 else 16000):yield mode,rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--strict",required=True,type=Path);p.add_argument("--wrap",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);strict=oracle(a.strict);wrap=oracle(a.wrap);counts=[0]*4;defined=[0]*4;excluded=[0]*4;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,x in cases():
            want=model(mode,x);assert n[mode](x)==want and strict["const"][mode](x)==want
            assert wrap["generic"][mode](x)==want and wrap["public"][mode](x)==want
            if strict_generic_defined(mode,x):
                assert strict["generic"][mode](x)==want and strict["public"][mode](x)==want;defined[mode]+=1
            else:excluded[mode]+=1
            counts[mode]+=1;raw=struct.pack("<3Q",mode,x,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,strict_constant_calls=sum(counts),wrap_generic_calls=sum(counts),wrap_public_calls=sum(counts),strict_generic_calls=sum(defined),strict_public_calls=sum(defined),strict_generic_defined_by_mode=defined,strict_generic_ub_excluded_by_mode=excluded,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
