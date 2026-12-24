#!/usr/bin/env python3
"""Copied sign extension with documented bit-index domain only."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_sign_extend32_value_v1","native_linux_sign_extend64_value_v1"];MASK=(1<<64)-1
def native(p):
    lib=C.CDLL(str(p));fs=[]
    for n in NAMES:
        f=getattr(lib,n);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;fs.append(f)
    return fs
def oracle(p):
    lib=C.CDLL(str(p));fs=[]
    for n in ("original32","original64"):
        f=getattr(lib,n);f.argtypes=[C.c_uint64,C.c_int];f.restype=C.c_uint64;fs.append(f)
    return fs
def model(mode,value,index):
    width=(32,64)[mode]
    if index>=width:return False,0
    modulus=1<<(index+1);v=value%modulus
    return True,(v if v<modulus//2 else v-modulus)&MASK
def cases():
    rng=random.Random(20261224)
    for mode,w in enumerate((32,64)):
        for i in range(w):
            h=1<<i;m=(h<<1)-1
            for x in sorted(set([0,1,h-1,h,h+1,m,MASK,m^MASK,(h-1)|(MASK^m),h|(MASK^m),MASK^h])):
                yield mode,x&MASK,i
            for _ in range(400):yield mode,rng.getrandbits(64),i
        for i in (w,w+1,127,128,255,256,257,2**32,2**31,MASK):
            for x in (0,1,MASK):yield mode,x,i
        for _ in range(1000):yield mode,rng.getrandbits(64),rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-o0",required=True,type=Path);p.add_argument("--original-o2",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_o0),oracle(a.original_o2)];count=orig=refusal=0;valid_by_mode=[0,0];h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,x,i in cases():
            valid,want=model(mode,x,i);assert n[mode](x,i,0)==int(valid) and n[mode](x,i,1)==want
            if valid:assert all(c[mode](x,i)==want for c in cs);orig+=2;valid_by_mode[mode]+=1
            else:refusal+=1
            count+=2;raw=struct.pack("<5Q",mode,x,i,int(valid),want);out.write(raw);h.update(raw)
    for mode in range(2):
        for invalid in (2,MASK):assert n[mode](0,0,invalid)==0;count+=1
        # Original C u8 shift narrowing means this undocumented index may
        # be defined; deliberately do not misclassify it as intrinsic UB.
        assert all(c[mode](1,256)==MASK for c in cs)
        assert n[mode](1,256,0)==0 and n[mode](1,256,1)==0;count+=2
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_original_calls=orig,valid_rows_by_mode=valid_by_mode,adapter_domain_refusal_rows=refusal,invalid_mode_controls=4,documented_outside_but_c_defined_controls=4,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
