#!/usr/bin/env python3
"""Independent copied arithmetic; no readahead IO or state."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
INIT="native_linux_readahead_initial_window_v1";NEXT="native_linux_readahead_next_window_v1";MASK=(1<<64)-1;TOP=1<<63
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for name in names:
        f=getattr(lib,name);f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,[INIT,NEXT])
def oracle(p):return bind(p,["initial_value","next_value"])
def model(mode,row):
    size,m=row
    if mode==0:
        if not 1<=size<=TOP:return False,0
        r=1<<(size-1).bit_length()
        if 32*r<=m:return True,4*r
        if 4*r<=m:return True,2*r
        return True,m
    # floor(m/16)>size iff m >= 16*(size+1).
    if m>=16*(size+1):return True,4*size
    if m>=2*size:return True,2*size
    return True,m
def cases():
    e=sorted(set([0,1,2,3,MASK,TOP,TOP-1,TOP+1]+[k+d for b in range(64) for k in (1<<b,) for d in (-1,0,1) if 0<=k+d<=MASK]))
    for mode in (0,1):
        yield from ((mode,row) for row in itertools.product(e,repeat=2))
    rng=random.Random(20261224)
    for _ in range(10000):
        s,m=rng.getrandbits(64),rng.getrandbits(64)
        yield 0,(s,m);yield 1,(s,m)
    for b in range(64):
        r=1<<b
        for d in (-1,0,1):
            for factor in (2,4,16,32):
                for m in (r*factor-1,r*factor,r*factor+1):
                    if 0<=r+d<=MASK and 0<=m<=MASK:
                        yield 0,(r+d,m);yield 1,(r+d,m)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);counts=[0,0];orig=[0,0];refusal=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,row in cases():
            valid,want=model(mode,row);got=n[mode](*row);assert got==want,(mode,row,want,got)
            if valid:assert c[mode](*row)==want;orig[mode]+=1
            else:refusal+=1
            counts[mode]+=1;b=struct.pack("<4Q",mode,*row,want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,actual_original_calls=sum(orig),original_by_mode=orig,adapter_refusals=refusal,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
