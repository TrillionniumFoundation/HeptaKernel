#!/usr/bin/env python3
"""Only copied hamming weight integers, no bitmap, pointers or state."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_hweight8_value_v1","native_linux_hweight16_value_v1","native_linux_hweight32_value_v1","native_linux_hweight64_value_v1"]
MASK=(1<<64)-1
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for n in names:
        f=getattr(lib,n);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def oracle(p):return {k:bind(p,[k+"_"+str(i) for i in range(4)]) for k in ("const","software","public")}
def model(mode,x):
    w=(8,16,32,64)[mode]
    return (x&((1<<w)-1)).bit_count()
def cases():
    for i in range(256):yield 0,i
    for i in range(65536):yield 1,i
    edge={0,1,MASK,0xFFFFFFFF,0x01234567,0x76543210,0xAAAAAAAA,0x55555555,0x01010101,0x80808080}
    edge.update(1<<i for i in range(64));edge.update(MASK^(1<<i) for i in range(64))
    rng=random.Random(20261224)
    for mode in range(4):
        for x in sorted(edge):yield mode,x
        for _ in range(256 if mode<2 else 768):yield mode,rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--rows",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);counts=[0]*4;h=hashlib.sha256()
    with a.corpus.open("wb") as out,a.rows.open("w") as rows:
        for mode,x in cases():
            want=model(mode,x);assert n[mode](x)==want
            counts[mode]+=1;rows.write(f"{{{mode},0x{x:x}ULL,0x{want:x}ULL}},\n");raw=struct.pack("<3Q",mode,x,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,original_hweight_long_calls=counts[2],actual_original_calls_per_successful_i386_build=3*sum(counts)+counts[2],corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
