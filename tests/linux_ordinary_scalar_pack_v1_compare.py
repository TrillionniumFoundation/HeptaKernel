#!/usr/bin/env python3
"""Bounded independent ordinary scalar graph models; no live state."""
import ctypes as C,hashlib,json,re,struct,random
from pathlib import Path
MASK=(1<<64)-1
WORD_EDGE=(0,1,2,3,MASK,0xffffffff,1<<32,0x8000000000000000,0x0102030405060708,0xaaaaaaaaaaaaaaaa,0x5555555555555555,0xffffffff00000000)
def model(name,args):
    x=args[0]
    if name in ("native_linux_fls32_v1","native_linux_fls64_v1","native_linux_ffs32_v1","native_linux_fls64_nonzero_v1","native_linux_ffs64_nonzero_v1"):
        if "32" in name:x&=0xffffffff
        bits=[i for i in range(64) if x>>i&1]
        if "nonzero" in name:return (bits[-1] if "fls" in name else bits[0]) if bits else (-22)&MASK
        return (bits[-1]+1 if "fls" in name else bits[0]+1) if bits else 0
    m=re.fullmatch(r"native_linux_(rol|ror)(8|16|32|64)_v1",name)
    if m:
        w=int(m[2]);s=(args[1]&0xffffffff)*(1 if m[1]=="rol" else -1)
        return sum(2**((i+s)%w) for i in range(w) if x>>i&1)
    m=re.fullmatch(r"native_linux_bitrev(8|16|32|8x4)_value_v1",name)
    if m:
        if m[1]=="8x4":return sum(2**((i//8)*8+7-i%8) for i in range(32) if x>>i&1)
        w=int(m[1]);return sum(2**(w-1-i) for i in range(w) if x>>i&1)
    m=re.fullmatch(r"native_linux_hweight(8|16|32|64)_value_v1",name)
    if m:return sum((x>>i)&1 for i in range(int(m[1])))
    m=re.fullmatch(r"native_linux_sign_extend(32|64)_value_v1",name)
    if m:
        i,mode=args[1:];w=int(m[1])
        if i>=w or mode>1:return 0
        if mode==0:return 1
        z=x%(2**(i+1));return (z if z<2**i else z-2**(i+1))&MASK
    m=re.fullmatch(r"native_linux_swab(16|32|64)_value_v1",name)
    if m:
        w=int(m[1]);return int.from_bytes((x%(2**w)).to_bytes(w//8,"big"),"little")
    if name in ("native_linux_swahw32_value_v1","native_linux_swahb32_value_v1"):
        b=(x&0xffffffff).to_bytes(4,"little");return int.from_bytes(b[2:]+b[:2] if "swahw" in name else bytes((b[1],b[0],b[3],b[2])),"little")
    m=re.fullmatch(r"native_linux_copied_byteorder(16|32|64)_value_v1",name)
    if m:
        p,t,mode=args[1:];w=int(m[1])
        if p>1 or t>1 or mode>1:return 0
        if mode==0:return 1
        b=(x%(2**w)).to_bytes(w//8,"big");return int.from_bytes(b,"big" if p==t else "little")
    m=re.fullmatch(r"native_linux_(upper|lower)(16|32)_value_v1",name)
    if m:
        w=int(m[2]);return ((x>>w) if m[1]=="upper" else x)%(2**w)
    if name in ("native_linux_repeat_byte_value_v1","native_linux_repeat_byte_u32_value_v1"):
        return x*sum(256**i for i in range(8))%(2**(32 if "_u32_" in name else 64))
    if name=="native_linux_repeat_byte_ilp32_value_v1":
        profile,v=args
        return v*sum(256**i for i in range(4))%(2**(32 if profile==0 else 64)) if profile<2 else 0
    m=re.fullmatch(r"native_linux_count_order(32|64)_value_v1",name)
    if m:
        v=x%(2**int(m[1]));return next(n for n in range(65) if 2**n>=v) if v else MASK
    if name=="native_linux_parity8_value_v1":return sum((x>>i)&1 for i in range(8))%2
    m=re.fullmatch(r"native_linux_fns(32|64)_value_v1",name)
    if m:
        w=int(m[1]);n=args[1]&0xffffffff;bits=[i for i in range(w) if x>>i&1];return bits[n] if n<len(bits) else w
    raise AssertionError(name)
def cases(names):
    rng=random.Random(20261224)
    for idx,(name,arity) in enumerate(names):
        if arity==1:args=[(v,) for v in WORD_EDGE+tuple(1<<i for i in range(64))+tuple(MASK^(1<<i) for i in range(64))]
        elif "repeat_byte_ilp32" in name:args=[(p,x) for p in (0,1,2,MASK) for x in WORD_EDGE]
        elif arity==2:args=[(x,n) for x in WORD_EDGE for n in (0,1,7,8,15,16,31,32,63,64,65,0xffffffff,1<<32,MASK)]
        elif arity==3:
            w=32 if "32" in name else 64;args=[(x,i,m) for x in WORD_EDGE for i in (0,1,w-2,w-1,w,w+1,256,MASK) for m in (0,1,2)]
        elif arity==4:args=[(x,p,t,m) for x in WORD_EDGE for p in (0,1,2) for t in (0,1,2) for m in (0,1,2)]
        else:raise AssertionError(name)
        args.extend(tuple(rng.getrandbits(64) for _ in range(arity)) for _ in range(16))
        for row in args:yield idx,name,row,model(name,row)
def bind(lib,names):
    l=C.CDLL(str(lib));fs=[]
    for name,n in names:
        f=getattr(l,name);f.argtypes=[C.c_uint64]*n;f.restype=C.c_uint64;fs.append(f)
    return fs
def compare(paths,names,output):
    fs=[bind(p,names) for p in paths];h=hashlib.sha256();counts=[0]*len(names)
    with output.open("wb") as out:
        for idx,name,row,want in cases(names):
            assert all(f[idx](*row)==want for f in fs),(name,row,want)
            counts[idx]+=1;raw=struct.pack("<7Q",idx,len(row),*row,*([0]*(4-len(row))),want);out.write(raw);h.update(raw)
    return dict(rows=sum(counts),native_calls=len(paths)*sum(counts),by_export={n:counts[i] for i,(n,_) in enumerate(names)},corpus_sha256=h.hexdigest())
