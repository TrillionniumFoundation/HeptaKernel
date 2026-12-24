#!/usr/bin/env python3
"""Copied ceil-log2 count arithmetic with original zero -1."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_count_order32_value_v1","native_linux_count_order64_value_v1"]
MASK=(1<<64)-1
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for n in names:
        f=getattr(lib,n);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def model(mode,v):
    v=v&0xffffffff if mode==0 else v
    if v==0:return MASK
    # independent minimum exponent whose power covers the count
    return next(n for n in range(65) if 2**n>=v)
def cases():
    rng=random.Random(20261224);edge={0,1,MASK,0xffffffff,0x100000000,0x100000001}
    for i in range(64):
        for d in (-1,0,1):edge.add((2**i+d)&MASK)
    for mode in (0,1):
        for v in sorted(edge):yield mode,v
        for v in range(4096):yield mode,v
        for _ in range(2000):yield mode,rng.getrandbits(64)
    for v in range(256):yield 0,(0x89abcdef<<32)|v
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--rows",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=bind(a.original,["original32","original_long"]);counts=[0,0];zeros=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out,a.rows.open("w") as rows:
        for mode,v in cases():
            want=model(mode,v);assert n[mode](v)==c[mode](v)==want
            if mode==0:rows.write(f"{{0x{v:x}ULL,0x{want:x}ULL}},\n")
            zeros+=want==MASK;counts[mode]+=1;raw=struct.pack("<3Q",mode,v,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),actual_original_lp64_calls=sum(counts),native_by_mode=counts,actual_i386_rows_per_profile=counts[0],actual_original_i386_calls_per_successful_build=2*counts[0],zero_minus_one_rows=zeros,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
