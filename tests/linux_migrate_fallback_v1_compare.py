#!/usr/bin/env python3
"""Original Linux fallback pure policy, independently modeled."""
import argparse,ctypes as C,hashlib,json,struct
from pathlib import Path
MASK=(1<<64)-1
EXPORTS=("native_linux_should_try_claim_block_v1","native_linux_find_suitable_fallback_v1")
def native(path):
    l=C.CDLL(str(path.resolve()));a=getattr(l,EXPORTS[0]);b=getattr(l,EXPORTS[1]);a.argtypes=[C.c_uint64]*4;b.argtypes=[C.c_uint64]*6;a.restype=b.restype=C.c_uint64;return a,b
def oracle(path):
    l=C.CDLL(str(path.resolve()));a=l.original_should_try_claim;b=l.original_find_fallback;a.argtypes=[C.c_uint64]*4;b.argtypes=[C.c_uint64]*6;a.restype=b.restype=C.c_uint64;return a,b
def claim(order,block,mt,disabled):
    if order>10 or block>10 or mt>2 or disabled>1:return MASK
    return int(order>=block//2 or mt!=1 or disabled!=0)
def fallback(order,block,mt,control,nr,mask):
    if order>10 or block>10 or mt>2 or control>7 or mask>63:return MASK
    if control&1 and not claim(order,block,mt,(control>>1)&1):return 65282
    if not nr:return 65281
    for m in ((2,1),(2,0),(0,1))[mt]:
        if mask>>m&1:return (m if control&4 else 255)<<8
    return 65281
def call(fs,mode,args):return fs[mode](*args)
def model(mode,args):return (claim,fallback)[mode](*args)
def cases():
    for o in range(11):
        for b in range(11):
            for mt in range(3):
                for d in range(2):yield 0,(o,b,mt,d)
                for c in range(8):
                    for n in (0,1,MASK):
                        for m in range(64):yield 1,(o,b,mt,c,n,m)
    for i in range(4):
        for bad in (11 if i<2 else 3 if i==2 else 2,MASK):
            args=[0,0,0,0];args[i]=bad;yield 0,tuple(args)
    for i in (0,1,2,3,5):
        for bad in ({0:11,1:11,2:3,3:8,5:64}[i],MASK):
            args=[0,0,0,0,1,0];args[i]=bad;yield 1,tuple(args)
def main():
    assert __debug__
    p=argparse.ArgumentParser()
    for n in ("native","original","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();nf=native(a.native);cf=oracle(a.original)
    states={};valid=invalid=0;digest=hashlib.sha256()
    with a.corpus.open("wb") as f:
        for mode,args in cases():
            want=model(mode,args);got=call(nf,mode,args);assert got==want,(mode,args,got,want)
            if want!=MASK:assert call(cf,mode,args)==want,(mode,args);valid+=1
            else:invalid+=1
            row=struct.pack("<8Q",mode,*args,*([0]*(6-len(args))),want);f.write(row);digest.update(row)
            key=str(mode)+":"+str(got);states[key]=states.get(key,0)+1
    r=dict(status="PASS",actual_native_calls=valid+invalid,actual_original_c_calls=valid,adapter_refusals=invalid,results=states,comparison_sha256=digest.hexdigest())
    a.output.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n");print(json.dumps(r))
if __name__=="__main__":main()
