#!/usr/bin/env python3
"""Copied two-word 128-bit integer interval only."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAME="native_linux_mask_interval128_value_v1"
MASK=(1<<64)-1
def bind(p,name,args):
    lib=C.CDLL(str(p));f=getattr(lib,name);f.argtypes=args;f.restype=C.c_uint64;return f
def native(p):return bind(p,NAME,[C.c_uint64]*3)
def oracle(p):return bind(p,"original",[C.c_uint64,C.c_int,C.c_int])
def model(mode,h,l):
    if mode>1 or h>=128 or l>h:return 0
    return (sum(2**i for i in range(l,h+1))>>(64*mode))&MASK
def cases():
    for h in range(128):
        for l in range(128):
            for mode in (0,1):yield mode,h,l
    for h in (128,129,255,MASK):
        for l in (0,63,64,127,128,MASK):
            for m in (0,1):yield m,h,l;yield m,l,h
    for m in (2,3,MASK):
        for h,l in ((0,0),(63,0),(127,0),(127,127),(128,0)):yield m,h,l
    rng=random.Random(20261224)
    for _ in range(5000):yield rng.randrange(2),rng.getrandbits(64),rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-o0",required=True,type=Path);p.add_argument("--original-o2",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_o0),oracle(a.original_o2)];ok=bad=oc=0;cross=0;hsh=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,h,l in cases():
            want=model(mode,h,l);assert n(mode,h,l)==want
            if mode<2 and l<=h<128:
                ok+=1;assert all(c(mode,h,l)==want for c in cs);oc+=2
                cross+=l<64<=h
            else:bad+=1
            raw=struct.pack("<4Q",mode,h,l,want);out.write(raw);hsh.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=ok+bad,defined_halfword_calls=ok,distinct_legal_intervals=8256,cross64_halfword_calls=cross,actual_original_calls=oc,adapter_refusals=bad,corpus_sha256=hsh.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
