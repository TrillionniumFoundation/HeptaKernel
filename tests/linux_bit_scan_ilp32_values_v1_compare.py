#!/usr/bin/env python3
"""Copied canonical bit scan with true i386 original branches."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_fls32_v1","native_linux_fls64_v1","native_linux_ffs32_v1","native_linux_fls64_nonzero_v1","native_linux_ffs64_nonzero_v1"]
MASK=(1<<64)-1;EINVAL=(-22)&MASK
def bind(p,names):
    lib=C.CDLL(str(p));fs=[]
    for n in names:
        f=getattr(lib,n);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES)
def model(mode,v):
    low=v&0xffffffff
    if mode==0:return low.bit_length()
    if mode==1:return v.bit_length()
    if mode==2:return (low&-low).bit_length()
    if mode==3:return v.bit_length()-1 if v else EINVAL
    return (v&-v).bit_length()-1 if v else EINVAL
def cases():
    values={0,1,2,3,MASK,MASK-1,0xffffffff,1<<32,0xffffffff00000000,1<<63,(1<<63)-1,0xaaaaaaaaaaaaaaaa,0x5555555555555555}
    for bit in range(64):
        word=1<<bit;values.update((word,word-1,word+1))
        for other in (0,1,17,31,32,47,63):values.add(word|(1<<other))
    rng=random.Random(0x4249545343414e);values.update(rng.getrandbits(64) for _ in range(1024))
    values.update(range(256));values.update((0x9abcdeff<<32)|x for x in range(256))
    for mode in range(5):
        for v in sorted(values):yield mode,v
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--rows",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);counts=[0]*5;h=hashlib.sha256();orig=extra=refusal=0
    with a.corpus.open("wb") as out,a.rows.open("w") as rows:
        for mode,v in cases():
            want=model(mode,v);assert n[mode](v)==want
            counts[mode]+=1
            if mode>=3 and v==0:refusal+=1
            else:
                rows.write(f"{{{mode},0x{v:x}ULL,0x{want:x}ULL}},\n");orig+=1
                extra+=mode in (0,2) and bool(v&0xffffffff)
            raw=struct.pack("<3Q",mode,v,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,actual_original_rows=orig,additional_original_32bit_nonzero_checks=extra,actual_original_calls_per_successful_i386_build=orig+extra,undefined_original_zero_not_executed=refusal,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
