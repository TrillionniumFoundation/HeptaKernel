#!/usr/bin/env python3
"""Copied scalar fns32; original absent sentinel 32."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAME="native_linux_fns32_value_v1"
MASK=(1<<64)-1
def bind(p):
    lib=C.CDLL(str(p));new=getattr(lib,NAME);old=lib.native_linux_fns64_value_v1
    for f in (new,old):f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64
    return new,old
def native(p):return bind(p)[0]
def model(w,n):
    bits=[i for i in range(32) if w>>i&1];n&=0xffffffff
    return bits[n] if n<len(bits) else 32
def cases():
    for w in range(256):
        for n in range(10):yield w,n
    edge={0,1,MASK,0xffffffff,0x100000000,0xffffffff00000000,0x55555555,0xaaaaaaaa}
    edge.update(1<<i for i in range(64));edge.update(MASK^(1<<i) for i in range(64))
    for w in sorted(edge):
        for n in (0,1,2,15,16,31,32,33,MASK,0x100000000,0x100000001):yield w,n
    rng=random.Random(20261224)
    for i in range(4000):
        yield rng.getrandbits(64),rng.randrange(35) if i%2 else rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--rows",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n,old=bind(a.native);count=absent=hi_n=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out,a.rows.open("w") as rows:
        for w,i in cases():
            want=model(w,i);got=n(w,i);prior=old(w&0xffffffff,i)
            assert got==want==(32 if prior==64 else prior)
            count+=1;absent+=prior==64;hi_n+=i>0xffffffff
            rows.write(f"{{0x{w:x}ULL,0x{i:x}ULL,0x{want:x}ULL}},\n");raw=struct.pack("<3Q",w,i,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_linked_fns64_comparison_calls=count,original_rows_per_successful_i386_build=count,actual_absent_remaps=absent,high_u32_count_narrowing_rows=hi_n,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
