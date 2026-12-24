#!/usr/bin/env python3
"""Only a copied word, not a real bitmap."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_parity8_value_v1","native_linux_fns64_value_v1"];MASK=(1<<64)-1
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for name,k in zip(names,(1,2)):
        f=getattr(lib,name);f.argtypes=[C.c_uint64]*k;f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def oracle(p):return bind(p,["parity_value","fns_value"])
def model(mode,w,n):
    if mode==0:return (w&255).bit_count()%2
    ix=[i for i in range(64) if (w>>i)&1];n=n&0xffffffff
    return ix[n] if n<len(ix) else 64
def invoke(fs,mode,w,n):return fs[0](w) if mode==0 else fs[1](w,n)
def cases():
    rng=random.Random(20261224)
    for w in range(256):
        yield 0,w,0
        for n in range(10):yield 1,w,n
    for w in range(65536):
        yield 1,w,w%18
    for i in range(64):
        for w in (1<<i,(1<<i)-1,MASK^(1<<i),MASK):
            for n in (0,1,63,64,65,0xffffffff,1<<32,(1<<32)+1,MASK):yield 1,w,n
    for _ in range(8000):
        w=rng.getrandbits(64);k=w.bit_count()
        yield 0,w,0
        for n in (0,max(0,k-1),k,k+1,rng.getrandbits(64),((1<<32)|(max(0,k-1)))):yield 1,w,n
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-o0",required=True,type=Path);p.add_argument("--original-o2",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_o0),oracle(a.original_o2)];counts=[0,0];absent=high_index=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,w,k in cases():
            want=model(mode,w,k);assert invoke(n,mode,w,k)==want and all(invoke(c,mode,w,k)==want for c in cs)
            counts[mode]+=1;absent+=mode==1 and want==64;high_index+=mode==1 and k>(1<<32)-1
            raw=struct.pack("<4Q",mode,w,k,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,actual_original_calls=2*sum(counts),fns_absent_results=absent,fns_input_n_narrowed_rows=high_index,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
