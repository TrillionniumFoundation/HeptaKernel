#!/usr/bin/env python3
"""Original vmstat threshold copied statistics, exact signed/unsigned model."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1;M32=(1<<32)-1
NORMAL="native_linux_vmstat_normal_threshold_v1"
PRESSURE="native_linux_vmstat_pressure_threshold_v1"
def bind(path,names):
    l=C.CDLL(str(path.resolve()));fs=tuple(getattr(l,n) for n in names)
    for f,k in zip(fs,(2,4)):f.argtypes=[C.c_uint64]*k;f.restype=C.c_uint64
    return fs
def native(p):return bind(p,(NORMAL,PRESSURE))
def oracle(p):return bind(p,("original_normal","original_pressure"))
def model(mode,row):
    if mode==0:
        managed,cpus=row
        if cpus>M32:return False,MASK
        return True,min(125,2*cpus.bit_length()*(1+((managed>>15)&M32).bit_length()))
    low,minv,boost,cpus=row
    if not 1<=cpus<=M32:return False,MASK
    distance=(low-minv)&M32;q=distance//cpus
    signed=q-(1<<32) if q>=1<<31 else q
    return True,min(125,max(1,signed))
def cases():
    cpus={0,1,2,3,4,127,128,129,(1<<31)-1,1<<31,M32,M32+1,MASK}
    for k in range(32):cpus.update((max(0,(1<<k)-1),1<<k,min(M32,(1<<k)+1)))
    managed={0,1,MASK,MASK-1,32767,32768,32769}
    for k in range(15,64):managed.update((max(0,(1<<k)-1),1<<k,min(MASK,(1<<k)+1)))
    for m in sorted(managed):
        for c in sorted(cpus):yield 0,(m,c)
    for l,m in ((0,0),(1,0),(0,1),(M32,0),(1<<31,0),((1<<31)-1,0),(1<<32,0),(1<<32|1,0),(0,M32),(MASK,0),(0,MASK),(1,2),(1000,1)):
        for b in (0,1,MASK,1<<63):
            for c in sorted(cpus):yield 1,(l,m,b,c)
    rng=random.Random(20261224)
    for _ in range(12000):
        yield 0,(rng.getrandbits(64),rng.getrandbits(32))
        yield 1,(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1,1<<32))
def main():
    p=argparse.ArgumentParser()
    for n in ("native","provider","original","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();fs=native(a.native);cs=oracle(a.original)
    f=C.CDLL(str(a.provider.resolve())).native_linux_fls32_v1;f.argtypes=[C.c_uint64];f.restype=C.c_uint64
    c=C.CDLL(str(a.original.resolve())).original_fls;c.argtypes=[C.c_uint64];c.restype=C.c_uint64
    rng=random.Random(20261225);bits=[0,1,M32,M32+1,MASK]+[rng.getrandbits(64) for _ in range(10000)]
    for v in bits:assert f(v)==c(v)==(v&M32).bit_length()
    total=refused=0;counts=[0,0];d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for mode,row in cases():
            valid,want=model(mode,row);got=fs[mode](*row);assert got==want,(mode,row,want,got)
            if valid:assert cs[mode](*row)==want;counts[mode]+=1
            else:refused+=1
            record=struct.pack("<6Q",mode,*row,*([0]*(4-len(row))),want);file.write(record);d.update(record);total+=1
    a.output.write_text(json.dumps(dict(actual_native_calls=total,actual_original_normal_calls=counts[0],actual_original_pressure_calls=counts[1],adapter_refusals=refused,actual_existing_fls32_direct_original_python=len(bits),sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
