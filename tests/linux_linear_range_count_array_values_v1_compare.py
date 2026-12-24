#!/usr/bin/env python3
"""Only abstract copied range counts and original signed addition domain."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
NAME="native_linux_linear_range_count_array2_value_v1";M=(1<<32)-1;MASK=(1<<64)-1;MIN=-(1<<31);MAX=(1<<31)-1
def native(p):
    lib=C.CDLL(str(p));f=getattr(lib,NAME);f.argtypes=[C.c_uint32]*4+[C.c_uint64];f.restype=C.c_uint64;return f
def oracle(p):
    lib=C.CDLL(str(p));f=lib.original_value;f.argtypes=[C.c_uint32]*4+[C.c_int];f.restype=C.c_uint64;return f
def signed(v):return v if v<=MAX else v-(1<<32)
def model(row):
    l0,h0,l1,h1,n=row
    if n>2:return "adapter",MASK
    if n==0:return "defined",0
    a=(h0-l0+1)&M
    if a==0 or n==1:return "defined",a
    b=(h1-l1+1)&M
    if b==0:return "defined",0
    s=signed(a)+signed(b)
    if not MIN<=s<=MAX:return "signed_ub",MASK
    return "defined",s&M
def cases():
    edge=(0,1,2,0x7fffffff,0x80000000,M-1,M)
    for row in itertools.product(edge,repeat=4):
        for n in (0,1,2):yield (*row,n)
    rng=random.Random(20261224)
    counts=(0,1,2,0x7ffffffe,0x7fffffff,0x80000000,0x80000001,M-1,M)
    for a,b in itertools.product(counts,repeat=2):
        for l0,l1 in ((0,0),(M,1),(123,456),(rng.getrandbits(32),rng.getrandbits(32))):
            yield l0,(l0+a-1)&M,l1,(l1+b-1)&M,2
    for _ in range(16000):
        row=tuple(rng.getrandbits(32) for i in range(4));yield (*row,rng.randrange(3))
    for n in (3,4,1<<32,MASK):
        for l0,h0 in ((0,0),(1,0),(0,M)):yield l0,h0,0,M,n
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);counts={"defined":0,"adapter":0,"signed_ub":0};early=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for row in cases():
            kind,want=model(row);got=n(*row);assert got==want,(row,kind,want,got)
            if kind=="defined":
                assert c(*row)==want
                if row[4]==2 and ((row[1]-row[0]+1)&M)==0:early+=1
            counts[kind]+=1;raw=struct.pack("<6Q",*row,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts.values()),actual_original_calls=counts["defined"],finite_adapter_refusals=counts["adapter"],original_reached_signed_ub_refusals=counts["signed_ub"],first_zero_early_stop_rows=early,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
