#!/usr/bin/env python3
"""Copied integer byte permutations only."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_swab16_value_v1","native_linux_swab32_value_v1","native_linux_swab64_value_v1","native_linux_swahw32_value_v1","native_linux_swahb32_value_v1"]
MASK=(1<<64)-1
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for n in names:
        f=getattr(lib,n);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def oracle(p):return {k:bind(p,[k+"_"+str(i) for i in range(5)]) for k in ("constant","fallback","public")}
def model(mode,v):
    w=(2,4,8,4,4)[mode];b=(v&((1<<(8*w))-1)).to_bytes(w,"little")
    if mode<3:r=b[::-1]
    elif mode==3:r=b[2:]+b[:2]
    else:r=bytes((b[1],b[0],b[3],b[2]))
    return int.from_bytes(r,"little")
def cases():
    rng=random.Random(20261224)
    for x in range(65536):yield 0,x
    edge=sorted(set([0,1,MASK,0xffffffff,0x0102030405060708,0x01234567,0xAAAAAAAAAAAAAAAA,0x5555555555555555]+[1<<i for i in range(64)]+[MASK^(1<<i) for i in range(64)]))
    for mode in range(5):
        for v in edge:yield mode,v
        for _ in range(3000 if mode==0 else 10000):yield mode,rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path)
    for k in ("generic","builtin","split"):p.add_argument("--original-"+k,required=True,type=Path)
    p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs={k:oracle(getattr(a,"original_"+k)) for k in ("generic","builtin","split")};counts=[0]*5;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,v in cases():
            want=model(mode,v);assert n[mode](v)==want
            assert all(f[k][mode](v)==want for f in cs.values() for k in ("constant","fallback","public"))
            counts[mode]+=1;raw=struct.pack("<3Q",mode,v,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,original_profiles=3,original_per_profile_per_path=sum(counts),actual_original_calls=9*sum(counts),corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
