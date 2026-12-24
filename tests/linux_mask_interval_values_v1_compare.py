#!/usr/bin/env python3
"""Copied unsigned masks only: no actual bitmap or field use."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAME="native_linux_mask_interval_value_v1"
MASK=(1<<64)-1
W=(8,16,32,64)
def bind(p,name,args):
    l=C.CDLL(str(p));f=getattr(l,name);f.argtypes=args;f.restype=C.c_uint64;return f
def native(p):return bind(p,NAME,[C.c_uint64]*3)
def oracle(p):return [bind(p,"original",[C.c_uint64,C.c_int,C.c_int]),bind(p,"single",[C.c_uint64,C.c_int]),bind(p,"original_long",[C.c_int,C.c_int]),bind(p,"original_ull",[C.c_int,C.c_int])]
def model(w,h,l):return sum(2**i for i in range(l,h+1)) if w in W and l<=h<w else 0
def cases():
    for w in W:
        for h in range(w):
            for l in range(w):yield w,h,l
        for x in (w,w+1,128,MASK):
            for y in (0,w-1,w,MASK):yield w,x,y;yield w,y,x
    for w in (0,1,7,9,17,31,33,63,65,128,MASK):
        for h,l in ((0,0),(63,3),(MASK,0),(0,MASK)):yield w,h,l
    rng=random.Random(20261224)
    for _ in range(10000):yield rng.choice(W),rng.getrandbits(64),rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);orig,bit,ul,ull=oracle(a.original);ok=bad=oc=bc=uc=0;hsh=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for w,h,l in cases():
            want=model(w,h,l);assert n(w,h,l)==want
            if want:
                ok+=1;assert orig(w,h,l)==want;oc+=1
                if h==l:assert bit(w,h)==want;bc+=1
                if w==64:assert ul(h,l)==ull(h,l)==want;uc+=2
            else:bad+=1
            raw=struct.pack("<4Q",w,h,l,want);out.write(raw);hsh.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=ok+bad,defined_intervals=ok,adapter_refusals=bad,actual_original_calls=oc+bc+uc,original_genmask=oc,original_bit=bc,original_ulong_ull=uc,corpus_sha256=hsh.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
