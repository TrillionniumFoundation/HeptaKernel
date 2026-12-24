#!/usr/bin/env python3
"""Only copied PSI fixed-point sample; no averages or actual state."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
NAME="native_linux_psi_sample_value_v1";MASK=(1<<64)-1;MOD=1<<64;TOP=1<<63
def bind(p,n):
    lib=C.CDLL(str(p));f=getattr(lib,n);f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;return f
def native(p):return bind(p,NAME)
def oracle(p):return bind(p,"original_value")
def model(row):
    time,period=row
    divisor=period%(1<<32)
    if not divisor:return False,MASK
    return True,(((100*time)%MOD)//divisor*2048)%MOD
def cases():
    edge=sorted(set([0,1,2,3,99,100,101,(1<<32)-1,1<<32,(1<<32)+1,MASK]+[k+d for b in range(64) for k in (1<<b,) for d in (-1,0,1) if 0<=k+d<=MASK]))
    yield from itertools.product(edge,repeat=2)
    rng=random.Random(20261224)
    for _ in range(18000):
        yield rng.getrandbits(64),rng.getrandbits(64)
    for _ in range(4000):
        t=rng.getrandbits(64);p=rng.getrandbits(32)<<32
        yield t,p
        yield t,p|1
        yield t,p|0xffffffff
    for t in range(0,150):
        for p in range(0,50):yield t,p
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);count=orig=refusal=truncated=wrap_num=wrap_fixed=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for row in cases():
            valid,want=model(row);got=n(*row);assert got==want,(row,want,got)
            if valid:
                assert want!=MASK and want%2048==0 and c(*row)==want
                orig+=1;word=row[1]%(1<<32);truncated+=row[1]!=word
                wrap_num+=row[0]*100>=MOD;wrap_fixed+=((row[0]*100)%MOD)//word*2048>=MOD
            else:refusal+=1
            count+=1;b=struct.pack("<3Q",*row,want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_original_calls=orig,independent_model_calls=count,adapter_refusals=refusal,defined_periods_truncated_to_u32=truncated,defined_time_multiplication_wrap=wrap_num,defined_fixed_multiplication_wrap=wrap_fixed,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
