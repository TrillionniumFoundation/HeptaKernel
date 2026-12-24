#!/usr/bin/env python3
"""Pure copied dynamic mask/word math; no actual register access."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAMES=["native_linux_dynamic_field_prep_value_v1","native_linux_dynamic_field_get_value_v1"];MASK=(1<<64)-1
def bind(p,names,argc):
    lib=C.CDLL(str(p));fs=[]
    for n in names:
        f=getattr(lib,n);f.argtypes=[C.c_uint64]*argc;f.restype=C.c_uint64;fs.append(f)
    return fs
def native(p):return bind(p,NAMES,3)
def oracle(p):return bind(p,["prep_value","get_value"],2)
def model(op,mask,word):
    if not mask:return False,0
    low=mask&(-mask)
    return True,((word*low)&MASK)&mask if op==0 else (word&mask)//low
def cases():
    rng=random.Random(20261224)
    for lo in range(64):
        for hi in range(lo,64):
            m=((1<<(hi-lo+1))-1)<<lo
            for w in (0,1,MASK,m,m^MASK,1<<lo,rng.getrandbits(64)):
                for op in (0,1):yield op,m,w
    for _ in range(14000):
        m=rng.getrandbits(64);w=rng.getrandbits(64)
        for op in (0,1):yield op,m,w
    for m in (0,1,2,0xAAAAAAAAAAAAAAAA,0x5555555555555555,MASK,1<<63):
        for w in (0,1,2,MASK,0x0102030405060708):
            for op in (0,1):yield op,m,w
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--original-o0",required=True,type=Path);p.add_argument("--original-o2",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);cs=[oracle(a.original_o0),oracle(a.original_o2)];count=orig=refusal=discontiguous=0;h=hashlib.sha256()
    for_masks=set()
    with a.corpus.open("wb") as out:
        for op,m,w in cases():
            valid,want=model(op,m,w);assert (n[op](m,w,0),n[op](m,w,1))==(int(valid),want)
            if valid:
                assert all(c[op](m,w)==want for c in cs);orig+=2
                base=m//(m&-m);discontiguous+=bool(base&(base+1))
                for_masks.add(m)
            else:refusal+=1
            count+=2;raw=struct.pack("<5Q",op,m,w,int(valid),want);out.write(raw);h.update(raw)
    for op in (0,1):
        for mode in (2,MASK):assert n[op](1,1,mode)==0;count+=1
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_original_calls=orig,distinct_valid_masks=len(for_masks),valid_discontiguous_rows=discontiguous,zero_mask_contract_refusal_rows=refusal,invalid_mode_controls=4,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
