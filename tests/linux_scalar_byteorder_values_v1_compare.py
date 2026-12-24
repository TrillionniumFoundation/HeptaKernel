#!/usr/bin/env python3
"""Copied integer representations, no real CPU configuration or memory."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=[f"native_linux_copied_byteorder{w}_value_v1" for w in (16,32,64)];MASK=(1<<64)-1
def native(p):
    lib=C.CDLL(str(p));fs=[]
    for n in NAMES:
        f=getattr(lib,n);f.argtypes=[C.c_uint64]*4;f.restype=C.c_uint64;fs.append(f)
    return fs
def oracle(p):
    lib=C.CDLL(str(p));f=lib.original_value;f.argtypes=[C.c_uint32]*3+[C.c_uint64];f.restype=C.c_uint64;return f
def model(w,v,p,t):
    if p>1 or t>1:return False,0
    b=(v&((1<<w)-1)).to_bytes(w//8,"little")
    return True,int.from_bytes(b if p==t else b[::-1],"little")
def cases():
    rng=random.Random(20261224)
    for v in range(65536):yield 0,v,0,1
    edge=(0,1,MASK,0xffffffff,0x0102030405060708,0xaaaaaaaaaaaaaaaa,0x5555555555555555)
    for mode,w in enumerate((16,32,64)):
        vals=list(edge)+[1<<i for i in range(64)]+[rng.getrandbits(64) for _ in range(1500)]
        for p in (0,1):
            for t in (0,1):
                for v in vals:yield mode,v,p,t
        for p,t in ((2,0),(0,2),(MASK,1),(1,MASK)):
            for v in edge:yield mode,v,p,t
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-le",required=True,type=Path);p.add_argument("--original-be",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_le),oracle(a.original_be)];counts=[0]*3;orig=refusal=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,v,p,t in cases():
            w=(16,32,64)[mode];valid,want=model(w,v,p,t);assert (n[mode](v,p,t,0),n[mode](v,p,t,1))==(int(valid),want)
            if valid:
                assert all(cs[p](w,t,k,v)==want for k in range(4));orig+=4
            else:refusal+=1
            counts[mode]+=2;raw=struct.pack("<6Q",mode,v,p,t,int(valid),want);out.write(raw);h.update(raw)
    for f in n:
        for mode in (2,MASK):assert f(0,0,0,mode)==0
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts)+6,native_by_width_excluding_mode_controls=counts,actual_original_calls=orig,adapter_invalid_profile_rows=refusal,invalid_mode_controls=6,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
