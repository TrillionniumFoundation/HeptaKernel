#!/usr/bin/env python3
"""Original Linux scalar PCP index oracles under THP off/on."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1;U32=(1<<32)-1
EXPORTS=("native_linux_pcp_allowed_order_v1","native_linux_pcp_order_to_index_v1","native_linux_pcp_index_to_order_v1","native_linux_pcp_admit_index_v1","native_linux_pcp_checked_index_to_order_v1")
def native(path):
    l=C.CDLL(str(path.resolve()));out=[]
    for i,n in enumerate(EXPORTS):
        f=getattr(l,n);f.argtypes=[C.c_uint64]*(3 if i in (1,3) else 2);f.restype=C.c_uint64;out.append(f)
    return out
def oracle(path):
    f=C.CDLL(str(path.resolve())).linux_pcp_oracle;f.argtypes=[C.c_uint,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def valid(mode,a,b,t):
    if t not in (0,1):return False
    if mode in (1,3):return a<=2 and b<=10
    if mode==4:return a<(14 if t else 12)
    return a<=U32
def model(mode,a,b,t):
    if not valid(mode,a,b,t):return MASK
    if mode==0:return int(a<=3 or t and a==9)
    if mode in (1,3):
        allowed=b<=3 or t and b==9
        if mode==3 and not allowed:return MASK-1
        if t and b>3:return 12+int(a==1)
        return 3*b+a
    if t and a>=12:return 9
    return a//3
def call(fs,m,a,b,t):return fs[m](a,b,t) if m in (1,3) else fs[m](a,t)
def cases():
    bad=(U32-1,U32,U32+1,1<<63,MASK)
    for t in (0,1,2,MASK):
        for a in (*range(64),*bad):yield 0,a,0,t
        for a in (*range(6),*bad):
            for b in (*range(17),*bad):
                yield 1,a,b,t;yield 3,a,b,t
        for a in (*range(1024),*bad):yield 2,a,0,t;yield 4,a,0,t
    # Exact division by three around many multiples and word boundaries.
    for k in (*range(1,1024),*((1<<n)//3 for n in range(1,33)),U32//3):
        for off in (-2,-1,0,1,2):
            x=3*k+off
            if 0<=x<=U32:
                for t in (0,1):yield 2,x,0,t
    rng=random.Random(2026122403)
    for _ in range(8192):
        x=rng.randrange(1<<32);yield 2,x,0,0;yield 2,x,0,1
def main():
    assert __debug__
    p=argparse.ArgumentParser()
    for n in ("native","thp","no-thp","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();fs=native(a.native);cs=[oracle(a.no_thp),oracle(a.thp)]
    counts={};n=0;valids=[0,0];invalid=0;digest=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for m,x,y,t in cases():
            want=model(m,x,y,t);got=call(fs,m,x,y,t);assert got==want,(m,x,y,t,got,want)
            if valid(m,x,y,t):assert cs[t](m,x,y)==want;valids[t]+=1
            else:invalid+=1
            row=struct.pack("<5Q",m,x,y,t,want);out.write(row);digest.update(row)
            n+=1;key=str(m)+":"+("invalid" if got==MASK else "not_admitted" if got==MASK-1 else "valid")
            counts[key]=counts.get(key,0)+1
    r=dict(status="PASS",actual_native_cases=n,original_c_cases=valids,adapter_refused=invalid,counts=counts,comparison_sha256=digest.hexdigest())
    a.output.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n");print(json.dumps(r))
if __name__=="__main__":main()
