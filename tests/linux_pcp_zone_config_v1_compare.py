#!/usr/bin/env python3
"""Pure PCP configuration snapshot with original x86-64 signed narrowing."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
INTMAX=(1<<31)-1
EX="native_linux_pcp_config_route_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def oracle(path):
    f=C.CDLL(str(path.resolve())).original_route;f.argtypes=[C.c_uint64]*8;f.restype=C.c_uint64;return f
def valid(x):
    mode,mmu,managed,low,boost,local,adding,online,frac=x
    if mode>2 or mmu>1 or local>INTMAX or adding>1 or online>INTMAX or frac>INTMAX or 0<frac<8:return False
    return not (mmu and mode and (local+adding>INTMAX or not (local+adding or online)))
def batch(mmu,managed):
    if not mmu:return 1
    b=min(managed//4096,64)
    if b<=1:return 1
    return (1<<(b+b//2).bit_length()-1)-1
def model(x):
    if not valid(x):return MASK
    mode,mmu,managed,low,boost,local,adding,online,frac=x
    b=batch(mmu,managed)
    if mode==0:return b
    if not mmu:return 0
    f=frac or (8 if mode==2 else 0)
    total=managed//f if f else (low+boost)&MASK
    q=total//(local+adding or online)
    signed=q&0xffffffff
    if signed&(1<<31):signed-=1<<32
    return max(signed,4*b)
def cases():
    for mmu in (0,1):
        for n in range(0,66):
            for managed in (max(0,n*4096-1),n*4096,n*4096+1):
                for mode in range(3):yield mode,mmu,managed,123456,0,1,0,1,0
        for managed in (0,4095,8192,262144,1<<31,1<<32,MASK):
            for total in (0,1,(1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<32)+1,MASK):
                for frac in (0,8,9,100,INTMAX):
                    for local,adding,online in ((0,0,1),(0,0,17),(0,1,17),(1,0,17),(1,1,17),(INTMAX,0,1),(INTMAX,1,1),(0,0,0)):
                        for mode in range(3):yield mode,mmu,managed,total,0,local,adding,online,frac
        for low,boost in ((MASK,1),(MASK-1,2),(MASK,0),(0,MASK),(1,MASK)):
            for mode in range(3):yield mode,mmu,MASK,low,boost,0,0,2,0
    rng=random.Random(20261224)
    for _ in range(10000):
        mode=rng.randrange(3);mmu=rng.randrange(2);managed,low,boost=(rng.getrandbits(64) for _ in range(3));local=rng.randrange(INTMAX+1);adding=rng.randrange(2);online=rng.randrange(INTMAX+1);frac=rng.choice((0,rng.randrange(8,INTMAX+1)))
        yield mode,mmu,managed,low,boost,local,adding,online,frac
    for i,bad in ((0,3),(1,2),(5,INTMAX+1),(6,2),(7,INTMAX+1),(8,1),(8,7),(8,INTMAX+1)):
        for v in (bad,MASK):
            row=[2,1,262144,100,0,1,0,1,0];row[i]=v;yield tuple(row)
def main():
    p=argparse.ArgumentParser()
    for n in ("native","mmu","nommu","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs=[oracle(a.nommu),oracle(a.mmu)];counts=[0,0,0,0];dig=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for row in cases():
            raw=struct.pack("<9Q",*row);b=C.create_string_buffer(raw);want=model(row);got=f(b,len(raw));assert got==want and b.raw[:72]==raw,(row,want,got)
            if valid(row):
                c=cs[row[1]](row[0],*row[2:]);assert c==want,(row,want,c);counts[1+row[1]]+=1
            else:counts[3]+=1
            counts[0]+=1;packed=struct.pack("<QQ",len(raw),want)+raw;file.write(packed);dig.update(packed)
    a.output.write_text(json.dumps(dict(actual_native_route_calls=counts[0],actual_original_nommu=counts[1],actual_original_mmu=counts[2],adapter_refusals=counts[3],sha256=dig.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
