#!/usr/bin/env python3
"""Ordinary abstract mask composition only, no real bitfield operations."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAME="native_linux_mask_shape_composed_value_v1"
MASK=(1<<64)-1
W=(8,16,32,64)
def bind(p,name,args):
    l=C.CDLL(str(p));f=getattr(l,name);f.argtypes=args;f.restype=C.c_uint64;return f
def native(p):return bind(p,NAME,[C.c_uint64]*4)
def oracle(p):return bind(p,"original",[C.c_uint64,C.c_uint64])
def intervals():
    for w in W:
        for h in range(w):
            for l in range(h+1):yield w,h,l
def model(mode,w,h,l):
    if w not in W or l>h or h>=w:return 0
    if mode==1:return 2**l
    if mode==2:return 2**(h-l+1)-1
    return 0
def cases():
    for w,h,l in intervals():
        for mode in (1,2):yield mode,w,h,l
    for w in W:
        for mode in (0,1,2,3,MASK):
            for h,l in ((0,0),(w-1,0),(w-1,w-1),(0,1),(w,0),(MASK,1),(0,MASK)):
                yield mode,w,h,l
    for w in (0,1,7,15,31,65,MASK):
        for mode in (1,2):yield mode,w,0,0
    rng=random.Random(20261224)
    for _ in range(4000):yield rng.randrange(5),rng.choice(W),rng.getrandbits(64),rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);p.add_argument("--output",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);ids={row:i for i,row in enumerate(intervals())};ok=bad=oc=0;hsh=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,w,h,l in cases():
            want=model(mode,w,h,l);assert n(mode,w,h,l)==want
            if want:
                index=ids[w,h,l];assert c(mode,index)==want;assert c(0,index)==sum(2**i for i in range(l,h+1));oc+=2;ok+=1
            else:bad+=1
            raw=struct.pack("<5Q",mode,w,h,l,want);out.write(raw);hsh.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=ok+bad,defined_compositions=ok,adapter_refusals=bad,actual_original_calls=oc,distinct_legal_intervals=len(ids),corpus_sha256=hsh.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
