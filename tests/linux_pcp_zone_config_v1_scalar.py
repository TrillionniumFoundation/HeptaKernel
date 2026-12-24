#!/usr/bin/env python3
"""Compare separate pure PCP provider exports against the original C slices."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
from linux_pcp_zone_config_v1_compare import MASK,INTMAX,batch
NAMES=("native_linux_pcp_batchsize_v1","native_linux_pcp_total_pages_v1","native_linux_pcp_high_value_v1")
def native(path):
    lib=C.CDLL(str(path.resolve()));fs=tuple(getattr(lib,n) for n in NAMES)
    for f,k in zip(fs,(2,5,6)):f.argtypes=[C.c_uint64]*k;f.restype=C.c_uint64
    return fs
def original(path):
    lib=C.CDLL(str(path.resolve()));fs=tuple(getattr(lib,n) for n in ("original_batch_scalar","original_total_scalar","original_high_scalar"))
    for f,k in zip(fs,(1,4,5)):f.argtypes=[C.c_uint64]*k;f.restype=C.c_uint64
    return fs
def model(mode,args):
    if args[0]>1:return MASK
    if mode==0:return batch(*args)
    if mode==1:
        mmu,managed,low,boost,f=args
        if f>INTMAX or 0<f<8:return MASK
        return (managed//f if f else (low+boost)&MASK) if mmu else 0
    mmu,b,t,l,a,o=args
    if not 1<=b<=63 or l>INTMAX or a>1 or o>INTMAX:return MASK
    if not mmu:return 0
    if l+a>INTMAX or not (l+a or o):return MASK
    q=(t//(l+a or o))&0xffffffff
    return max(q-(1<<32) if q>=1<<31 else q,4*b)
def cases():
    for mmu in (0,1):
        for k in range(66):
            for m in (max(0,k*4096-1),k*4096,k*4096+1,MASK):yield 0,(mmu,m)
        for f in (0,8,9,100,INTMAX):
            for m in (0,1,4096,1<<32,MASK):
                for l,b in ((0,0),(MASK,1),(MASK,0),(1,MASK),(100,200)):yield 1,(mmu,m,l,b,f)
        for b in (1,2,3,7,15,31,63):
            for t in (0,1,4,100,(1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<32)+1,MASK):
                for l,a,o in ((0,0,1),(0,0,7),(0,1,7),(1,0,7),(1,1,7),(0,0,0),(INTMAX,1,1),(INTMAX,0,1)):yield 2,(mmu,b,t,l,a,o)
    rng=random.Random(20261225)
    for _ in range(12000):
        mmu=rng.randrange(2);m,l,b=(rng.getrandbits(64) for _ in range(3));f=rng.choice((0,rng.randrange(8,INTMAX+1)));yield 1,(mmu,m,l,b,f)
        yield 2,(mmu,rng.randrange(1,64),m,rng.randrange(INTMAX+1),rng.randrange(2),rng.randrange(INTMAX+1))
    for mode,args in ((0,(2,0)),(1,(1,0,0,0,7)),(1,(1,0,0,0,INTMAX+1)),(2,(1,0,0,1,0,1)),(2,(1,64,0,1,0,1)),(2,(1,1,0,1,2,1)),(2,(1,1,0,INTMAX+1,0,1)),(2,(1,1,0,0,0,INTMAX+1))):yield mode,args
def main():
    p=argparse.ArgumentParser()
    for n in ("native","mmu","nommu","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();fs=native(a.native);cs=[original(a.nommu),original(a.mmu)];count=refused=original_count=nommu_adapter=0;d=hashlib.sha256()
    for mode,args in cases():
        want=model(mode,args);got=fs[mode](*args);assert got==want,(mode,args,want,got)
        # A total of UINT64_MAX is legitimate; distinguish domain validity.
        valid=want!=MASK or (mode==1 and args[0]==1 and args[4]==0 and ((args[2]+args[3])&MASK)==MASK)
        if valid:
            assert cs[args[0]][mode](*args[1:])==want
            if mode==1 and args[0]==0:nommu_adapter+=1
            else:original_count+=1
        else:refused+=1
        d.update(struct.pack("<8Q",mode,*args,*([0]*(6-len(args))),want));count+=1
    a.output.write_text(json.dumps(dict(actual_native_scalar_calls=count,actual_original_c_calls=original_count,nommu_no_total_adapter_cases=nommu_adapter,adapter_refusals=refused,sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
