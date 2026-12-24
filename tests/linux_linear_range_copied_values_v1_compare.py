#!/usr/bin/env python3
"""Abstract copied linear-range integer mappings; no actual device."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
NAMES=["native_linux_linear_range_"+x+"_v1" for x in ("count","max","get","low","high","within")];M=(1<<32)-1;MASK=(1<<64)-1;OK=1<<32;FOUND=1<<33
def native(p):
    lib=C.CDLL(str(p));fs=[]
    for i,n in enumerate(NAMES):
        f=getattr(lib,n);f.argtypes=[C.c_uint32,C.c_uint32,C.c_uint64] if i==0 else [C.c_uint32]*(4 if i==1 else 5);f.restype=C.c_uint64;fs.append(f)
    return fs
def oracle(p):
    lib=C.CDLL(str(p));f=lib.original_value;f.argtypes=[C.c_uint32]*6;f.restype=C.c_uint64;return f
def model(op,row):
    m,l,h,s,q=row
    if op==0:
        if q>1:return False,MASK
        return True,(h-l+1)&M if q else 0
    mx=(m+(h-l)*s)&M
    if op==1:return True,mx
    if op==2:return True,OK|((m+(q-l)*s)&M) if l<=q<=h else 0
    if op==3:
        if m>q:return True,0
        if mx<q:return True,OK|h
        return True,OK|FOUND|((l+((q-m)//s if s else 0))&M)
    if op==4:
        if mx<q:return True,0
        if m>q:return True,OK|l
        v=h if s==0 else (l+(((q-m+s-1)&M)//s))&M
        return True,OK|FOUND|v
    if m>q:return True,l
    if mx<q:return True,h
    return True,(l+((q-m)//s if s else 0))&M
def invoke(fs,op,row):
    m,l,h,s,q=row
    if op==0:return fs[0](l,h,q)
    if op==1:return fs[1](m,l,h,s)
    return fs[op](*row)
def cases():
    edge=(0,1,2,M-1,M)
    for op in range(6):
        for m,l,h,s,q in itertools.product(edge,repeat=5):
            yield op,(m,l,h,s,q)
    rng=random.Random(20261224)
    for _ in range(2400):
        m,l,h,s=[rng.getrandbits(32) for _ in range(4)]
        if _%3==0:m,l,h,s=[rng.randrange(1000) for _ in range(4)]
        mx=(m+(h-l)*s)&M
        for op in range(6):
            q=(0,1,2,MASK)[rng.randrange(4)] if op==0 else rng.choice([rng.getrandbits(32),m,mx,l,h,(mx+1)&M,(m-1)&M])
            yield op,(m,l,h,s,q)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);c=oracle(a.original);counts=[0]*6;orig=refusal=0;h=hashlib.sha256();low_error=high_error=wrap_ranges=0
    with a.corpus.open("wb") as out:
        for op,row in cases():
            valid,want=model(op,row);got=invoke(n,op,row);assert got==want,(op,row,want,got)
            if valid:
                assert c(op,*row)==want;orig+=1
                low_error+=op==3 and want==0;high_error+=op==4 and want==0
                m,l,mx,s,q=row;wrap_ranges+=op==1 and not 0<=m+(mx-l)*s<=M
            else:refusal+=1
            counts[op]+=1;raw=struct.pack("<7Q",op,*row,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_op=counts,actual_original_calls=orig,invalid_presence_adapter_rows=refusal,original_low_error_rows=low_error,original_high_error_rows=high_error,max_range_wrap_rows=wrap_ranges,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
