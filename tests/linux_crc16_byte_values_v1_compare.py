#!/usr/bin/env python3
"""Original CRC16 scalar numerical bytes only."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_crc_ccitt_byte_value_v1","native_linux_crc_itu_t_byte_value_v1"];MASK=(1<<64)-1
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for n in names:
        f=getattr(lib,n);f.argtypes=[C.c_uint64,C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def oracle(p):return bind(p,["original_ccitt","original_itu"])
def model(mode,seed,byte):
    seed&=0xffff;byte&=255
    if mode==0:
        v=seed^byte
        for _ in range(8):v=(v>>1)^(0x8408 if v&1 else 0)
    else:
        v=seed^(byte<<8)
        for _ in range(8):v=((v<<1)&0xffff)^(0x1021 if v&0x8000 else 0)
    return v
def cases():
    rng=random.Random(20261224)
    for mode in (0,1):
        for seed in range(65536):yield mode,seed,0
        for seed in (0,1,0x80,0x8000,0xffff,0xAAAA,0x5555,0xff00,0xff):
            for b in range(256):yield mode,seed,b
        for _ in range(12000):yield mode,rng.getrandbits(64),rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-o0",required=True,type=Path);p.add_argument("--original-o2",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_o0),oracle(a.original_o2)];counts=[0,0];h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,s,b in cases():
            want=model(mode,s,b);got=n[mode](s,b);assert got==want and all(c[mode](s,b)==want for c in cs),(mode,s,b,want,got)
            counts[mode]+=1;raw=struct.pack("<4Q",mode,s,b,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,actual_original_calls=2*sum(counts),all_seed_values_at_byte_zero_per_mode=65536,all_original_table_indices_per_mode=256,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
