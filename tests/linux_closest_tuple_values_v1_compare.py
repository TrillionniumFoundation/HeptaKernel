#!/usr/bin/env python3
"""Original ordered tuple arithmetic, no actual arrays or device reads."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
NAMES=[f"native_linux_closest_{d}{k}_value_v1" for d in ("asc","desc") for k in range(1,5)]
MIN=-(1<<63);MAX=(1<<63)-1;MASK=(1<<64)-1
def native(p):
    lib=C.CDLL(str(p));fs=[]
    for i,n in enumerate(NAMES):
        f=getattr(lib,n);f.argtypes=[C.c_int64]*(i%4+2);f.restype=C.c_uint64;fs.append(f)
    return fs
def oracle(p):
    lib=C.CDLL(str(p));f=lib.original_value;f.argtypes=[C.c_uint,C.c_uint]+[C.c_int64]*5;f.restype=C.c_uint64;return f
def checked(x):
    if not MIN<=x<=MAX:raise OverflowError
    return x
def model(mode,x,vals):
    desc=mode>=4;k=mode%4+1;v=vals[:k]
    if v!=tuple(sorted(v,reverse=desc)):return "unsorted",MASK
    # Original descending iteration visits the same low-to-high neighbor pairs.
    order=list(range(k-1,-1,-1)) if desc else list(range(k))
    try:
        for l,h in zip(order,order[1:]):
            s=checked(v[l]+v[h]);mid=s//2 if s>=0 else -((-s)//2)
            if x<=mid:
                left=checked(x-v[l]);right=checked(v[h]-x)
                return "defined",h if right<left else l
        return "defined",order[-1]
    except OverflowError:return "reached_ub",MASK
def cases():
    rng=random.Random(20261224)
    for mode in range(8):
        desc=mode>=4;k=mode%4+1
        for row in itertools.combinations_with_replacement((-5,-3,-2,-1,0,1,2,3,5),k):
            v=tuple(sorted(row,reverse=desc))+(0,)*(4-k)
            for x in range(-7,8):yield mode,x,v
        edges=(MIN,MIN+1,-1,0,1,MAX-1,MAX)
        for row in itertools.combinations_with_replacement(edges,k):
            v=tuple(sorted(row,reverse=desc))+(0,)*(4-k)
            for x in edges:yield mode,x,v
        for j in range(1500):
            row=tuple(rng.randrange(MIN,MAX+1) for _ in range(k))
            if j%3:row=tuple(sorted(row,reverse=desc))
            x=rng.randrange(MIN,MAX+1)
            yield mode,x,row+(0,)*(4-k)
def invoke(fs,mode,x,vals):return fs[mode](x,*vals[:mode%4+1])
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);counts={"defined":0,"unsorted":0,"reached_ub":0};modes=[0]*8;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,x,vals in cases():
            kind,want=model(mode,x,vals);got=invoke(n,mode,x,vals);assert got==want,(mode,x,vals,kind,want,got)
            if kind=="defined":assert c(int(mode>=4),mode%4+1,x,*vals)==want
            counts[kind]+=1;modes[mode]+=1;raw=struct.pack("<Q5qQ",mode,x,*vals,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(modes),native_by_mode=modes,actual_original_calls=counts["defined"],adapter_unsorted_rows=counts["unsorted"],adapter_reached_ub_rows=counts["reached_ub"],corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
