#!/usr/bin/env python3
"""Pure copied memory estimate; no system queries."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
NAME="native_linux_mem_available_copied_v1";MASK=(1<<64)-1;SIGN=1<<63
def native(p):
    lib=C.CDLL(str(p));f=getattr(lib,NAME);f.argtypes=[C.c_uint64]*5;f.restype=C.c_uint64;return f
def oracle(p):
    lib=C.CDLL(str(p));f=lib.original_value;f.argtypes=[C.c_uint64]*5;f.restype=C.c_uint64;return f
def model(row):
    f,r,c,rc,w=row
    # Unlike machine-width stages, arbitrary precision final formula then mod 2^64.
    x=(f-r+max(c-w,c-c//2)+max(rc-w,rc-rc//2))% (1<<64)
    return x if x<SIGN else 0
def cases():
    edges=(0,1,2,3,7,8,9,SIGN-1,SIGN,SIGN+1,MASK-1,MASK)
    yield from itertools.product(edges[:4]+edges[-5:],repeat=5)
    rng=random.Random(20261224)
    for _ in range(15000):
        yield tuple(rng.getrandbits(64) for i in range(5))
    for _ in range(3000):
        c,rc,w=(rng.randrange(1<<32) for i in range(3))
        r=rng.randrange(1<<32)
        base=max(c-w,c-c//2)+max(rc-w,rc-rc//2)
        for target in (0,1,SIGN-1,SIGN,SIGN+1,MASK):
            yield ((r-base+target)&MASK,r,c,rc,w)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);count=zero=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for row in cases():
            want=model(row);assert c(*row)==want and n(*row)==want,(row,want,c(*row),n(*row))
            zero+=want==0;count+=1;b=struct.pack("<6Q",*row,want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_original_calls=count,independent_model_calls=count,zero_results=zero,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
