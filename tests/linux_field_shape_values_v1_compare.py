#!/usr/bin/env python3
"""Copied scalar mask-shape arithmetic, not actual bitfield operations."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAME="native_linux_field_shape_value_v1"
MASK=(1<<64)-1
def bind(p,name):
    l=C.CDLL(str(p));f=getattr(l,name);f.argtypes=[C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def native(p):return bind(p,NAME)
def oracle(p):return bind(p,"original")
def valid_masks():return sorted({((1<<n)-1)<<i for i in range(64) for n in range(1,65-i)})
def model(mode,field):
    if field==0:return 1 if mode==0 else 0
    # independent interval of set bit positions; no original carry formula
    bits=[i for i in range(64) if field>>i&1]
    valid=len(bits)==bits[-1]-bits[0]+1
    if not valid:return 0
    if mode==0:return 3
    if mode==1:return 2**bits[0]
    if mode==2:return 2**len(bits)-1
    return 0
def cases():
    rng=random.Random(20261224)
    for f in [0]+valid_masks():
        for mode in range(3):yield mode,f
    for _ in range(9000):
        f=rng.getrandbits(64)
        for mode in range(3):yield mode,f
    for mode in [3,4,MASK]:
        for f in (0,1,MASK,5):yield mode,f
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);counts=[0]*3;bad=0;invalid_mode=0;oc=0;h=hashlib.sha256()
    valid=set(valid_masks())
    with a.corpus.open("wb") as out:
        for mode,f in cases():
            want=model(mode,f);assert n(mode,f)==want
            if mode<3:
                counts[mode]+=1
                if f in valid:
                    if mode==1:assert c(1,f)==want;oc+=1
                    elif mode==2:assert c(2,f)==c(3,f)==want;oc+=2
                elif f==0 and mode==1:assert c(1,f)==want;oc+=1
                elif f!=0:bad+=1
            else:invalid_mode+=1
            raw=struct.pack("<3Q",mode,f,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts)+invalid_mode,actual_original_calls=oc,native_by_mode=counts,invalid_shape_refusals=bad,invalid_mode_refusals=invalid_mode,legal_nonzero_masks=len(valid),corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
