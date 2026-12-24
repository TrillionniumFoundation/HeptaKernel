#!/usr/bin/env python3
"""Unsigned wide model of isolated immutable Linux watermark boost proposal."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
EXPORTS=("native_linux_watermark_boost_decision_v1","native_linux_watermark_boost_value_v1")
def bind(path,names):
    lib=C.CDLL(str(path.resolve()));fs=tuple(getattr(lib,n) for n in names)
    for f in fs:f.argtypes=[C.c_uint64]*6;f.restype=C.c_uint64
    return fs
def native(path):return bind(path,EXPORTS)
def oracle(path):return bind(path,("original_decision","original_value"))
def valid(args):return args[0]<=2147483647 and args[1]<=1 and args[2]<=10
def model(mode,args):
    if not valid(args):return MASK
    factor,kdump,order,managed,high,current=args
    pages=2**order
    q,r=divmod(high,10000)
    frac=(q*factor+(r*factor)//10000)&MASK
    ok=bool(factor and not kdump and pages*4<=managed and frac)
    return int(ok) if mode==0 else min((current+pages)&MASK,max(pages,frac)) if ok else current
def cases():
    for b in range(11):
        pages=2**b
        for f in (0,1,2,9999,10000,10001,15000,2147483647):
            for d in (0,1):
                for m in (4*pages-1,4*pages,4*pages+1,MASK):
                    for h in (0,1,9999,10000,10001,MASK-10000,MASK):
                        for c in (0,pages-1,pages,MASK-pages,MASK-pages+1,MASK):
                            for mode in range(2):yield mode,(f,d,b,m,h,c)
    rng=random.Random(20261224)
    for _ in range(4096):
        x=(rng.randrange(1<<31),rng.randrange(2),rng.randrange(11),*(rng.getrandbits(64) for _ in range(3)))
        for mode in range(2):yield mode,x
    for i,first in enumerate((2147483648,2,11)):
        for bad in (first,MASK):
            row=[15000,0,9,2048,20000,0];row[i]=bad
            for mode in range(2):yield mode,tuple(row)
def call(fs,mode,args):return fs[mode](*args)
def main():
    p=argparse.ArgumentParser()
    for x in ("native","original","output","corpus"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();n=native(a.native);c=oracle(a.original);count=original=refused=0;digest=hashlib.sha256()
    with a.corpus.open("wb") as dest:
        for mode,row in cases():
            want=model(mode,row);assert call(n,mode,row)==want,(mode,row,want,call(n,mode,row))
            if valid(row):assert call(c,mode,row)==want,(mode,row,want,call(c,mode,row));original+=1
            else:refused+=1
            raw=struct.pack("<8Q",mode,*row,want);dest.write(raw);digest.update(raw);count+=1
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_original_c_calls=original,adapter_refusals=refused,corpus_sha256=digest.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
