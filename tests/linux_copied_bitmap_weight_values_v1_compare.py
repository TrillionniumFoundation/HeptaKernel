#!/usr/bin/env python3
"""Only four explicitly copied scalar words; not a live bitmap."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAME="native_linux_copied_bitmap_weight4_value_v1";MASK=(1<<64)-1
def native(p):
    lib=C.CDLL(str(p));f=getattr(lib,NAME);f.argtypes=[C.c_uint64]*5;f.restype=C.c_uint64;return f
def oracle(p):
    lib=C.CDLL(str(p));f=lib.original_value;f.argtypes=[C.c_uint64]*4+[C.c_uint];f.restype=C.c_uint64;return f
def model(row):
    *ws,bits=row
    if bits>256:return False,MASK
    packed=sum(w<<(64*i) for i,w in enumerate(ws));return True,(packed&((1<<bits)-1)).bit_count()
def cases():
    rng=random.Random(20261224)
    edge=(0,1,MASK,0xAAAAAAAAAAAAAAAA,0x5555555555555555,1<<63)
    for bits in range(257):
        for w in edge:yield (w,w,w,w,bits)
        for _ in range(30):
            ws=tuple(rng.getrandbits(64) for i in range(4));yield (*ws,bits)
            # Same selected prefix but all unselected suffix bits complemented.
            packed=sum(w<<(64*i) for i,w in enumerate(ws));other=packed^(((1<<256)-1)^((1<<bits)-1))
            yield (*tuple((other>>(64*i))&MASK for i in range(4)),bits)
    for i in range(256):
        ws=tuple(((1<<i)>>(64*j))&MASK for j in range(4))
        for bits in (0,i,min(256,i+1),256):yield (*ws,bits)
    for b in (257,258,511,512,1<<32,(1<<32)+1,MASK):
        for w in edge:yield (w,w,w,w,b)
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-slow",required=True,type=Path);p.add_argument("--original-fast",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_slow),oracle(a.original_fast)];count=orig=refusal=0;covered=set();h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for row in cases():
            valid,want=model(row);assert n(*row)==want,(row,want,n(*row))
            if valid:assert all(c(*row)==want for c in cs);orig+=2;covered.add(row[4])
            else:refusal+=1
            count+=1;raw=struct.pack("<6Q",*row,want);out.write(raw);h.update(raw)
    assert covered==set(range(257))
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_original_calls=orig,adapter_refusal_rows=refusal,all_prefix_lengths_0_to_256=len(covered),suffix_complement_pair_count=257*30,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
