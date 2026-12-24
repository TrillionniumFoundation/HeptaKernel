#!/usr/bin/env python3
"""Copied integer golden-ratio high product; no pointer or table access."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_hash32_raw_value_v1","native_linux_hash32_slice_value_v1","native_linux_hash64_lp64_slice_value_v1","native_linux_hash64_32math_slice_value_v1"];MASK=(1<<64)-1;M32=(1<<32)-1;G32=0x61c88647;G64=0x61c8864680b583eb
def bind(p,names,orig=False):
    lib=C.CDLL(str(p));fs=[]
    for i,name in enumerate(names):
        f=getattr(lib,name);f.argtypes=[C.c_uint64] if i==0 else [C.c_uint64,C.c_uint if orig else C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def oracle(p):return bind(p,["raw32","original32","original64"],True)
def model(mode,v,bits):
    if mode==0:return True,(v*G32)% (1<<32)
    w=64 if mode==2 else 32
    if not 1<=bits<=w:return False,MASK
    if mode==2:return True,((v*G64)%(1<<64) >> (64-bits))&M32
    x=((v&M32)^(((v>>32)*G32)&M32)) if mode==3 else v
    return True,((x*G32)%(1<<32))>>(32-bits)
def invoke(n,mode,v,bits):return n[mode](v) if mode==0 else n[mode](v,bits)
def cases():
    edge=sorted(set([0,1,MASK,M32,1<<32,0xAAAAAAAAAAAAAAAA,0x5555555555555555,G32,G64]+[1<<i for i in range(64)]+[MASK^(1<<i) for i in range(64)]))
    for v in edge:
        yield 0,v,0
        for mode in (1,2,3):
            w=64 if mode==2 else 32
            for bits in list(range(w+1))+[w+1,65,1<<32,MASK]:yield mode,v,bits
    rng=random.Random(20261224)
    for _ in range(4500):
        v=rng.getrandbits(64);yield 0,v,0
        for mode in (1,2,3):
            w=64 if mode==2 else 32
            yield mode,v,rng.randrange(1,w+1)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-32",required=True,type=Path);p.add_argument("--original-64",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_32),oracle(a.original_64)];counts=[0]*4;orig=refusal=wide=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,v,bits in cases():
            valid,want=model(mode,v,bits);got=invoke(n,mode,v,bits);assert got==want,(mode,v,bits,want,got)
            if valid:
                if mode==0:assert all(c[0](v)==want for c in cs);orig+=2
                elif mode==1:assert all(c[1](v,bits)==want for c in cs);orig+=2
                else:assert cs[1 if mode==2 else 0][2](v,bits)==want;orig+=1;wide+=mode==2 and bits>32
            else:refusal+=1
            counts[mode]+=1;raw=struct.pack("<4Q",mode,v,bits,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,actual_original_calls=orig,adapter_refusal_rows=refusal,lp64_defined_bits_above_32_truncated_to_u32_rows=wide,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
