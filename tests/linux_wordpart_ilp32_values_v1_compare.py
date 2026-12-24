#!/usr/bin/env python3
"""x86-64 HIA copied ILP32 numerical type profile; true i386 original rows."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAME="native_linux_repeat_byte_ilp32_value_v1"
NAMES=["native_linux_upper32_value_v1","native_linux_lower32_value_v1","native_linux_upper16_value_v1","native_linux_lower16_value_v1","native_linux_repeat_byte_u32_value_v1"]
MASK=(1<<64)-1
def bind(lib,name,args):
    f=getattr(lib,name);f.argtypes=[C.c_uint64]*args;f.restype=C.c_uint64;return f
def native(p):
    lib=C.CDLL(str(p));route=bind(lib,NAME,2);old=[bind(lib,n,1) for n in NAMES]
    def call(mode,profile,v):
        if mode==4:return route(profile,v)
        x=v&0xffffffff if profile==0 else v
        return old[mode if mode<4 else 4](x)
    return call,route,old
def model(mode,profile,v):
    if profile not in (0,1):return 0
    x=v&0xffffffff if profile==0 else v
    if mode<4:
        w=(32,32,16,16)[mode];shift=(32,0,16,0)[mode]
        return (x>>shift)&((1<<w)-1)
    prod=x*sum(256**i for i in range(4))
    return prod&((1<<(64 if mode==4 and profile==1 else 32))-1)
def cases():
    rng=random.Random(20261224)
    edge=sorted({0,1,255,256,257,0xffffffff,0x100000000,MASK,0x0102030405060708,0xaaaaaaaaaaaaaaaa,0x5555555555555555}|{1<<i for i in range(64)}|{MASK^(1<<i) for i in range(64)})
    for profile in (0,1):
        for mode in range(6):
            for v in edge:yield mode,profile,v
            for v in range(256):yield mode,profile,v
            for _ in range(300):yield mode,profile,rng.getrandbits(64)
    for profile in (2,3,MASK):
        for v in (0,1,0xffffffff,MASK):yield 4,profile,v
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--rows",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);p.add_argument("--output",required=True,type=Path);a=p.parse_args()
    n,route,old=native(a.native);h=hashlib.sha256();ok=bad=diff=0
    with a.corpus.open("wb") as out,a.rows.open("w") as rows:
        for mode,profile,v in cases():
            want=model(mode,profile,v);assert n(mode,profile,v)==want
            if profile<2:
                rows.write(f"{{{mode},{profile},0x{v:x}ULL,0x{want:x}ULL}},\n");ok+=1
                if mode==4 and profile==1:
                    diff+=(want!=(v*sum(256**i for i in range(8)))&MASK)
            else:bad+=1
            raw=struct.pack("<4Q",mode,profile,v,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=ok+bad,original_rows_per_i386_profile=ok,adapter_refusals=bad,wide_repeat_rows_differ_from_lp64=diff,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
