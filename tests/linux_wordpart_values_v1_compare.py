#!/usr/bin/env python3
"""Copied integer word parts and repeat-byte arithmetic only."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=['native_linux_upper32_value_v1', 'native_linux_lower32_value_v1', 'native_linux_upper16_value_v1', 'native_linux_lower16_value_v1', 'native_linux_repeat_byte_value_v1', 'native_linux_repeat_byte_u32_value_v1']
MASK=(1<<64)-1
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for n in names:
        f=getattr(lib,n);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def oracle(p):return {k:bind(p,[k+"_"+str(i) for i in range(6)]) for k in ("wide","narrow")}
def model(mode,v):
    if mode<4:
        width=(32,32,16,16)[mode];shift=(32,0,16,0)[mode]
        return (v>>shift)&((1<<width)-1)
    return (v*sum(256**i for i in range(8)))&((1<<(64 if mode==4 else 32))-1)
def cases():
    rng=random.Random(20261224)
    edge=sorted(set([0,1,255,256,257,MASK,0xffffffff,0x0102030405060708,0x01234567,0xAAAAAAAAAAAAAAAA,0x5555555555555555]+[1<<i for i in range(64)]+[MASK^(1<<i) for i in range(64)]))
    for mode in range(6):
        for v in edge:yield mode,v
        for v in range(256):yield mode,v
        for _ in range(3000):yield mode,rng.getrandbits(64)
    for v in range(65536):yield 5,v
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path)
    for k in ("o0","o2"):p.add_argument("--original-"+k,required=True,type=Path)
    p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs={k:oracle(getattr(a,"original_"+k)) for k in ("o0","o2")};counts=[0]*6;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,v in cases():
            for kind,x in (("wide",v),("narrow",v&0xffffffff)):
                want=model(mode,x);assert n[mode](x)==want
                assert all(f[kind][mode](v)==want for f in cs.values())
                counts[mode]+=1;raw=struct.pack("<3Q",mode,x,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,original_profiles=2,actual_original_calls=2*sum(counts),corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
