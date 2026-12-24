#!/usr/bin/env python3
"""Pure copied display numbers, no real meminfo/proc reads."""
import argparse,ctypes as C,hashlib,itertools,json,random,struct
from pathlib import Path
CACHE="native_linux_meminfo_cached_value_v1";KIB="native_linux_meminfo_pages_kib_value_v1";MASK=(1<<64)-1;SIGN=1<<63
def bind(p,names,arities):
    lib=C.CDLL(str(p));fs=[]
    for name,argc in zip(names,arities):
        f=getattr(lib,name);f.argtypes=[C.c_uint64]*argc;f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,[CACHE,KIB],[3,2])
def oracle(p):return bind(p,["cached_value","kib_value"],[3,1])
def model(mode,row):
    if mode==0:
        f,s,b=row;v=(f-s-b)%(1<<64)
        return True,v if v<SIGN else 0
    p,s=row
    if s not in (12,14,16):return False,MASK
    return True,(p*2**(s-10))%(1<<64)
def cases():
    edge=(0,1,2,3,7,8,15,31,32,SIGN-1,SIGN,SIGN+1,MASK-1,MASK)
    for row in itertools.product(edge,repeat=3):yield 0,row
    rng=random.Random(20261224)
    for _ in range(15000):
        yield 0,tuple(rng.getrandbits(64) for _ in range(3))
    for _ in range(2500):
        s=rng.getrandbits(64);b=rng.getrandbits(64)
        for v in (0,1,SIGN-1,SIGN,SIGN+1,MASK):
            yield 0,((s+b+v)&MASK,s,b)
    pe=sorted(set(edge+(12,14,16)+tuple(k+d for i in range(64) for k in (1<<i,) for d in (-1,0,1) if 0<=k+d<=MASK)))
    for s in (0,9,10,11,12,13,14,15,16,17,63,64,MASK):
        for p in pe:yield 1,(p,s)
    for _ in range(9000):
        p=rng.getrandbits(64)
        yield 1,(p,(12,14,16)[rng.randrange(3)])
        yield 1,(p,rng.getrandbits(64))
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-12",required=True,type=Path);p.add_argument("--original-14",required=True,type=Path);p.add_argument("--original-16",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs={s:oracle(getattr(a,"original_"+str(s))) for s in (12,14,16)};counts=[0,0];orig=[0,0];byshift={12:0,14:0,16:0};refusal=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,row in cases():
            valid,want=model(mode,row);got=n[mode](*row);assert got==want,(mode,row,want,got)
            if valid:
                if mode==0:assert all(c[0](*row)==want for c in cs.values());orig[0]+=3
                else:assert cs[row[1]][1](row[0])==want;orig[1]+=1;byshift[row[1]]+=1
            else:refusal+=1
            counts[mode]+=1;b=struct.pack("<5Q",mode,*row,*([0] if mode==1 else []),want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,actual_original_calls=sum(orig),original_by_mode=orig,original_kib_by_shift=byshift,adapter_refusals=refusal,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
