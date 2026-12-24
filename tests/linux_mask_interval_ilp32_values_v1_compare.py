#!/usr/bin/env python3
"""Copied fixed unsigned masks, explicit ILP32 original comparison."""
import argparse,ctypes as C,hashlib,json,struct
from pathlib import Path
NAME="native_linux_mask_interval_value_v1"
MASK=(1<<64)-1
W=(8,16,32,64)
def native(p):
    lib=C.CDLL(str(p));f=getattr(lib,NAME);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;return f
def model(w,h,l):return sum(2**i for i in range(l,h+1)) if w in W and l<=h<w else 0
def cases():
    for w in W:
        for h in range(w):
            for l in range(w):yield w,h,l
        for x in (w,w+1,128,MASK):
            for y in (0,w-1,w,MASK):yield w,x,y;yield w,y,x
    for w in (0,1,7,9,17,31,33,63,65,128,MASK):
        for h,l in ((0,0),(63,3),(MASK,0),(0,MASK)):yield w,h,l
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--rows",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);good=bad=bit=ul=ull=0;hsh=hashlib.sha256()
    with a.corpus.open("wb") as out,a.rows.open("w") as rows:
        for w,h,l in cases():
            want=model(w,h,l);assert n(w,h,l)==want
            if want:
                good+=1;bit+=h==l;ul+=w==32;ull+=w==64
                rows.write(f"{{{w},{h},{l},0x{want:x}ULL}},\n")
            else:bad+=1
            raw=struct.pack("<4Q",w,h,l,want);out.write(raw);hsh.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=good+bad,original_rows=good,adapter_refusals=bad,actual_original_calls_per_successful_i386_build=good+bit+ul+ull,original_fixed=good,original_bit=bit,original_ulong32=ul,original_ull64=ull,corpus_sha256=hsh.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
