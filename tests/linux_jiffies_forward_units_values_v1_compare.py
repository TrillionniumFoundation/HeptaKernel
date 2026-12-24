#!/usr/bin/env python3
"""Copied forward unit arithmetic, synthetic HZ profiles only."""
import argparse,ctypes as C,hashlib,json,math,random,struct
from pathlib import Path
HZ=(100,250,300,1000,1024,2000)
NAMES=[f"native_linux_jiffies_to_{unit}{width}_copied_value_v1" for unit in ("msecs","usecs") for width in (32,64)]
NAME=NAMES[0]
MASK=(1<<64)-1
def constants(hz,limit):
    g=math.gcd(hz,limit)
    s=next(i for i in range(64) if ((limit<<i)-1)//hz+1>=2**31)
    return dict(mul32=((limit<<s)-1)//hz+1,shr32=s,num=limit//g,den=hz//g)
def native(path):
    lib=C.CDLL(str(path));fs=[getattr(lib,n) for n in NAMES]
    for f in fs:f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64
    return lambda i,hz,j,mode:fs[i](hz,j,mode)
def model(i,hz,j,mode):
    if hz not in HZ or mode not in (0,1):return 0
    if mode==0:return 1
    width=(32,64)[i%2];mask=(1<<width)-1;x=j&mask;limit=1000 if i<2 else 1000000
    c=constants(hz,limit)
    if limit%hz==0:out=x*(limit//hz)
    elif i<2 and hz%limit==0:out=((x+hz//limit-1)&mask)//(hz//limit)
    elif width==32:out=((x*c["mul32"]+((1<<c["shr32"])-1 if i<2 else 0))&MASK)>>c["shr32"]
    else:out=((x*c["num"]+(c["den"]-1 if i<2 else 0))&MASK)//c["den"]
    return out&0xffffffff
def values(hz):
    rng=random.Random(20261224+hz)
    edge={0,1,2,hz-1,hz,hz+1,0xffffffff,0x100000000,MASK,MASK-1}
    for b in (32,64):
        for i in range(b):
            edge|={1<<i,(1<<i)-1,((1<<b)-1)^(1<<i)}
        for lim in (1000,1000000):
            c=constants(hz,lim)
            for n in (c["num"],c["mul32"],c["den"]):
                v=((1<<b)-1)//n;edge|={v,max(0,v-1),min(MASK,v+1)}
    return sorted(edge|{rng.getrandbits(32) for _ in range(128)}|{rng.getrandbits(64) for _ in range(256)})
def cases():
    for hz in HZ:
        for i in range(4):
            for j in values(hz):yield i,hz,j,1
            for j in (0,1,0xffffffff,MASK):yield i,hz,j,0
    for i in range(4):
        for hz in (0,99,301,MASK):
            for mode in (0,1):yield i,hz,MASK,mode
        for hz in HZ:
            for mode in (2,MASK):yield i,hz,MASK,mode
def main():
    p=argparse.ArgumentParser()
    for opt in ("native","profiles","output","corpus"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();call=native(a.native);fs={};rows={}
    for hz in HZ:
        lib=C.CDLL(str(a.profiles/f"hz-{hz}/original.so"));fs[hz]=[lib.original_msec,lib.original_usec]
        for f in fs[hz]:f.argtypes=[C.c_uint64];f.restype=C.c_uint64
        vals=values(hz);rows[str(hz)]=len(vals)
        (a.profiles/f"hz-{hz}/rows.inc").write_text("".join(f"{{{j}ULL,{model(0,hz,j,1)}ULL,{model(2,hz,j,1)}ULL}},\n" for j in vals))
    total=lp64=ilp32=refused=valid=ideal_diff=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for i,hz,j,mode in cases():
            want=model(i,hz,j,mode);assert call(i,hz,j,mode)==want,(i,hz,j,mode,want,call(i,hz,j,mode))
            total+=1
            if hz not in HZ or mode not in (0,1):refused+=1
            elif mode==0:valid+=1
            else:
                if i%2:assert fs[hz][i//2](j)==want;lp64+=1
                else:ilp32+=1
                x=j&((1<<(32 if i%2==0 else 64))-1);lim=1000 if i<2 else 1000000;ideal=(x*lim+(hz-1 if i<2 else 0))//hz&0xffffffff
                ideal_diff+=want!=ideal
            b=struct.pack("<5Q",i,hz,j,mode,want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,lp64_c_calls=lp64,ilp32_model_calls=ilp32,adapter_refusals=refused,validity_only=valid,distinct_from_unbounded_ideal_low32=ideal_diff,rows_by_i386_profile=rows,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
