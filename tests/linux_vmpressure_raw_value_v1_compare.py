#!/usr/bin/env python3
"""Only copied pressure percentage arithmetic; no levels or actual state."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
NAME="native_linux_vmpressure_raw_value_v1";MASK=(1<<64)-1;MOD=1<<64;TOP=1<<63
def bind(p,n):
    lib=C.CDLL(str(p));f=getattr(lib,n);f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;return f
def native(p):return bind(p,NAME)
def oracle(p):return bind(p,"original_value")
def model(row):
    scanned,reclaimed=row
    if reclaimed>=scanned:return True,0
    scale=(scanned+reclaimed)%MOD
    if scale==0:return False,MASK
    # Arbitrary precision then exact reductions at original unsigned operations.
    ratio=(reclaimed*scale)%MOD//scanned
    pressure=(scale-ratio)%MOD
    return True,((pressure*100)%MOD)//scale
def cases():
    edge=sorted(set([0,1,2,3,4,99,100,101,TOP-1,TOP,TOP+1,MASK-1,MASK]+[k+d for b in range(64) for k in (1<<b,) for d in (-1,0,1) if 0<=k+d<=MASK]))
    yield from itertools.product(edge,repeat=2)
    rng=random.Random(20261224)
    for i in range(16000):
        s=rng.getrandbits(64);r=rng.getrandbits(64)
        yield s,r
        if i<3000:
            yield s,s
            yield s,(s-1)&MASK
            yield s,(s+1)&MASK
    for i in range(1000):
        s=TOP+rng.randrange(1,TOP)
        for d in (-2,-1,0,1,2):yield s,(MOD-s+d)&MASK
    for s in range(1,150):
        for r in range(0,s+2):yield s,r
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);count=orig=refusal=fast=max_value=wrap_cases=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for row in cases():
            valid,want=model(row);got=n(*row);assert got==want,(row,want,got)
            if valid:
                assert 0<=want<=100 and c(*row)==want
                orig+=1;fast+=row[1]>=row[0];max_value=max(max_value,want)
                if row[1]<row[0]:
                    scale=(row[0]+row[1])%MOD;ratio=(row[1]*scale)%MOD//row[0];pressure=scale-ratio
                    wrap_cases+=row[0]+row[1]>=MOD or row[1]*scale>=MOD or pressure*100>=MOD
            else:refusal+=1
            count+=1;b=struct.pack("<3Q",*row,want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_original_calls=orig,independent_model_calls=count,adapter_refusals=refusal,zero_fast_path=fast,maximum_defined_value=max_value,defined_rows_with_unsigned_wrap=wrap_cases,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
