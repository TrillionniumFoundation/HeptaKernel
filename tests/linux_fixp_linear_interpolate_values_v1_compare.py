#!/usr/bin/env python3
"""Pure copied five-integer interpolation."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
NAME="native_linux_fixp_linear_interpolate_value_v1";MIN=-(1<<31);MAX=(1<<31)-1;M=(1<<32)-1;OK=1<<32
def bind(p,name):
    lib=C.CDLL(str(p));f=getattr(lib,name);f.argtypes=[C.c_int32]*5;f.restype=C.c_uint64;return f
def native(p):return bind(p,NAME)
def oracle(p):return bind(p,"original_value")
def checked(v):
    if not MIN<=v<=MAX:raise OverflowError
    return v
def model(row):
    x0,y0,x1,y1,x=row
    if y0==y1 or x==x0:return "first",OK|(y0&M)
    if x1==x0 or x==x1:return "last",OK|(y1&M)
    try:
        dy=checked(y1-y0);dx=checked(x-x0);den=checked(x1-x0);p=checked(dy*dx)
        if p==MIN and den==-1:raise OverflowError
        q=abs(p)//abs(den);q=-q if (p<0)!=(den<0) else q
        value=checked(y0+q);return "defined_calc",OK|(value&M)
    except OverflowError:return "reached_ub",0
def cases():
    edge=(MIN,MIN+1,-1,0,1,MAX-1,MAX)
    yield from itertools.product(edge,repeat=5)
    rng=random.Random(20261224)
    for _ in range(16000):
        r=tuple(rng.randrange(MIN,MAX+1) for _ in range(5)) if _%2 else tuple(rng.randrange(-65536,65536) for _ in range(5))
        yield r
    for _ in range(1500):
        x0,y0,x1,y1,x=[rng.randrange(MIN,MAX+1) for _ in range(5)]
        yield x0,y0,x0,y1,x
        yield x0,y0,x1,y0,x
        yield x0,y0,x1,y1,x0
        yield x0,y0,x1,y1,x1
    yield from ((0,MIN,2,MAX,1),(MIN,0,MIN+1,1,MAX),(MIN,0,MAX,1,MIN+1),(0,0,1,MAX,2),(0,0,-1,MIN,1),(0,MAX-1,1,MAX,2))
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);counts={"first":0,"last":0,"defined_calc":0,"reached_ub":0};h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for row in cases():
            kind,want=model(row);got=n(*row);assert got==want,(row,kind,want,got)
            if kind!="reached_ub":assert c(*row)==want
            counts[kind]+=1;raw=struct.pack("<5qQ",*row,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts.values()),actual_original_calls=sum(v for k,v in counts.items() if k!="reached_ub"),paths=counts,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
