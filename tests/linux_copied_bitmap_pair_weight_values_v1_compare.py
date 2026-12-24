#!/usr/bin/env python3
"""Two pairs of copied scalar words; no bitmap pointer."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_copied_pair_and_weight2_value_v1","native_linux_copied_pair_andnot_weight2_value_v1"];MASK=(1<<64)-1
def bind(p,names,original=False):
    lib=C.CDLL(str(p));fs=[]
    for name in names:
        f=getattr(lib,name);f.argtypes=[C.c_uint64]*4+[C.c_uint if original else C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def oracle(p):return bind(p,["and_value","andnot_value"],True)
def model(mode,row):
    a,b,c,d,bits=row
    if bits>128:return False,MASK
    left=a+(b<<64);right=c+(d<<64);mask=(1<<bits)-1
    combined=left&right if mode==0 else left&~right
    return True,(combined&mask).bit_count()
def cases():
    rng=random.Random(20261224);edge=(0,1,MASK,0xAAAAAAAAAAAAAAAA,0x5555555555555555,1<<63)
    for bits in range(129):
        for a in edge:
            for c in edge:
                for mode in (0,1):yield mode,(a,a,c,c,bits)
        for _ in range(24):
            a,b,c,d=[rng.getrandbits(64) for _ in range(4)]
            mask=((1<<128)-1)^((1<<bits)-1);l=(a+(b<<64))^mask;r=(c+(d<<64))^mask
            for mode in (0,1):
                yield mode,(a,b,c,d,bits)
                yield mode,(l&MASK,l>>64,r&MASK,r>>64,bits)
    for b in (129,130,255,256,1<<32,MASK):
        for a in edge:
            for mode in (0,1):yield mode,(a,MASK,a,0,b)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-slow",required=True,type=Path);p.add_argument("--original-fast",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_slow),oracle(a.original_fast)];counts=[0,0];orig=refusal=0;covered=set();h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,row in cases():
            valid,want=model(mode,row);got=n[mode](*row);assert got==want,(mode,row,want,got)
            if valid:assert all(c[mode](*row)==want for c in cs);orig+=2;covered.add(row[4])
            else:refusal+=1
            counts[mode]+=1;raw=struct.pack("<7Q",mode,*row,want);out.write(raw);h.update(raw)
    assert covered==set(range(129))
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,actual_original_calls=orig,adapter_refusal_rows=refusal,prefix_lengths=len(covered),suffix_complement_pairs=129*24*2,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
