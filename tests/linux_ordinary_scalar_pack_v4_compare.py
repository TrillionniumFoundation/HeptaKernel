#!/usr/bin/env python3
"""Capacity-24 ordinary scalar graph including shared log2 and typed bool/u32."""
import ctypes as C,hashlib,struct,random
import linux_ordinary_scalar_pack_v3_compare as prior
MASK=(1<<64)-1
TYPE={"u64":C.c_uint64,"i64":C.c_int64,"i32":C.c_int32,"u32":C.c_uint32,"bool":C.c_bool}
LOG2={"native_linux_ilog2_u32_fallback_v1","native_linux_ilog2_u64_fallback_v1","native_linux_ilog2_literal_value_v1","native_linux_is_power_of_2_v1","native_linux_roundup_pow2_value_v1","native_linux_rounddown_pow2_value_v1","native_linux_order_base_2_v1","native_linux_bits_per_v1","native_linux_max_pow2_factor_u32_v1"}
def model(n,x):
    if n=="native_linux_ilog2_u32_fallback_v1":x&=0xffffffff;return (x.bit_length()-1)&MASK
    if n=="native_linux_ilog2_u64_fallback_v1":return (x.bit_length()-1)&MASK
    if n=="native_linux_ilog2_literal_value_v1":return max(0,x.bit_length()-1)
    if n=="native_linux_is_power_of_2_v1":return int(x!=0 and x.bit_count()==1)
    if n=="native_linux_roundup_pow2_value_v1":return 1<<(x-1).bit_length() if 0<x<=1<<63 else 0
    if n=="native_linux_rounddown_pow2_value_v1":return 1<<(x.bit_length()-1) if x else 0
    if n=="native_linux_order_base_2_v1":return (x-1).bit_length() if x>1 else 0
    if n=="native_linux_bits_per_v1":return max(1,x.bit_length())
    if n=="native_linux_max_pow2_factor_u32_v1":
        x&=0xffffffff;return next((2**i for i in range(32) if x>>i&1),0)
    raise AssertionError(n)
def rows(names,oldnames):
    idx={n:i for i,(n,_) in enumerate(names)}
    previous=[(n,sig) for n,sig in names if n not in LOG2]
    for _,n,row,want in prior.rows(previous,oldnames):yield idx[n],n,row,want
    edge={0,1,2,MASK,0xffffffff,1<<32,0x100000001}
    for i in range(64):
        for d in (-1,0,1):edge.add((2**i+d)&MASK)
    rng=random.Random(20261225);edge.update(rng.getrandbits(64) for _ in range(64))
    for n in sorted(LOG2):
        for x in sorted(edge):yield idx[n],n,(x,),model(n,x)
def bind(lib,names):
    l=C.CDLL(str(lib));fs=[]
    for name,sig in names:
        f=getattr(l,name);f.argtypes=[TYPE[x] for x in sig["params"]];f.restype=TYPE[sig["result"]];fs.append(f)
    return fs
def compare(paths,names,oldnames,output):
    fs=[bind(p,names) for p in paths];h=hashlib.sha256();counts=[0]*len(names)
    with output.open("wb") as out:
        for idx,name,row,want in rows(names,oldnames):
            assert all((f[idx](*row)&MASK)==want for f in fs),(name,row,want)
            counts[idx]+=1;raw=struct.pack("<8Q",idx,len(row),*row,*([0]*(5-len(row))),want);out.write(raw);h.update(raw)
    assert all(counts)
    return dict(rows=sum(counts),native_calls=len(paths)*sum(counts),by_export={n:counts[i] for i,(n,_) in enumerate(names)},corpus_sha256=h.hexdigest())
