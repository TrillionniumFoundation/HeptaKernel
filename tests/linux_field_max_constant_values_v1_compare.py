#!/usr/bin/env python3
"""Public FIELD_MAX constant masks, copied numeric results only."""
import argparse,ctypes as C,hashlib,json,struct,random
from pathlib import Path
NAME="native_linux_field_shape_value_v1"
MASK=(1<<64)-1
def bind(p,name,argc):
    lib=C.CDLL(str(p));f=getattr(lib,name);f.argtypes=[C.c_uint64]*argc;f.restype=C.c_uint64;return f
def native(p):return bind(p,NAME,2)
def oracle(p):return bind(p,"original",1)
def intervals():
    for w in (8,16,32,64):
        for h in range(w):
            for l in range(h+1):yield w,h,l
def model(f):
    if not f:return 0
    bits=[i for i in range(64) if f>>i&1]
    return 2**len(bits)-1 if len(bits)==bits[-1]-bits[0]+1 else 0
def cases():
    for idx,(w,h,l) in enumerate(intervals()):
        f=sum(2**i for i in range(l,h+1));yield idx,f,model(f)
    for f in (0,5,9,0xaaaaaaaaaaaaaaaa,0x8000000000000001):yield None,f,0
    rng=random.Random(20261224)
    for _ in range(2500):
        f=rng.getrandbits(64)
        if not model(f):yield None,f,0
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);ok=bad=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for idx,f,want in cases():
            assert n(2,f)==want
            if idx is not None:assert c(idx)==want;ok+=1
            else:bad+=1
            raw=struct.pack("<3Q",2,f,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=ok+bad,actual_original_literal_calls=ok,adapter_invalid_shape_rows=bad,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
