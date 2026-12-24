#!/usr/bin/env python3
"""Bounded mixed-ABI ordinary scalar models for the larger real graph."""
import ctypes as C,hashlib,struct,random,re
from pathlib import Path
import linux_ordinary_scalar_pack_v1_compare as base
MASK=(1<<64)-1
TYPE={"u64":C.c_uint64,"i64":C.c_int64,"i32":C.c_int32}
SLUG=["mk_to_mc","mc_to_mk","k_to_mc","mc_to_k","dk_to_c","c_to_dk","dk_to_mc_offset","dk_to_mc","mc_to_dk","k_to_c","c_to_k"]
def signed(x,w=64):
    x%=2**w
    return x if x<2**(w-1) else x-2**w
def trunc(n,d):return (abs(n)//abs(d))*(-1 if (n<0)!=(d<0) else 1)
def interval(w,h,l):return sum(2**i for i in range(l,h+1)) if w in (8,16,32,64) and l<=h<w else 0
def temp_model(op,t,o,width):
    lo=-2**(width-1);hi=2**(width-1)-1
    def chk(x):
        if not lo<=x<=hi:raise OverflowError
        return x
    def rnd(x,d):return trunc(chk(x+d//2 if x>0 else x-d//2),d)
    try:
        t=chk(signed(t));o=signed(o)
        if op==0:v=chk(t-273150)
        elif op==1:v=chk(t+273150)
        elif op==2:v=chk(chk(t*1000)-273150)
        elif op==3:v=rnd(chk(t+273150),1000)
        elif op==4:v=rnd(chk(chk(t*100)-273150),1000)
        elif op==5:v=rnd(chk(chk(t*1000)+273150),100)
        elif op==6:v=chk(chk(t*100)-chk(o))
        elif op==7:v=chk(chk(t*100)-273150)
        elif op==8:v=rnd(chk(t+273150),100)
        elif op==9:v=chk(t-273)
        elif op==10:v=chk(t+273)
        else:raise AssertionError(op)
        return True,v&MASK
    except OverflowError:return False,0
def model(name,args):
    if name=="native_linux_mask_interval_value_v1":return interval(*args)
    if name=="native_linux_mask_interval128_value_v1":
        m,h,l=args
        return (sum(2**i for i in range(l,h+1))>>(64*m))&MASK if m<2 and l<=h<128 else 0
    if name=="native_linux_field_shape_value_v1":
        mode,x=args
        if x==0:return 1 if mode==0 else 0
        bits=[i for i in range(64) if (x>>i)&1]
        if len(bits)!=bits[-1]-bits[0]+1:return 0
        return (3,2**bits[0],2**len(bits)-1)[mode] if mode<3 else 0
    if name=="native_linux_mask_shape_composed_value_v1":
        m,w,h,l=args
        if w not in (8,16,32,64) or l>h or h>=w:return 0
        return 2**l if m==1 else 2**(h-l+1)-1 if m==2 else 0
    if name.startswith("native_linux_dynamic_field_"):
        m,w,mode=args
        if not m or mode>1:return 0
        if mode==0:return 1
        first=next(i for i in range(64) if m>>i&1)
        return ((w<<first)&m) if "_prep_" in name else (w&m)>>first
    if name.startswith("native_linux_div"):
        x,y=args
        if "u64" in name:
            assert y;return x%y if "remainder" in name else x//y
        x=signed(x);y=signed(y,32 if "_div_s64_" in name else 64)
        assert y and not(x==-(1<<63) and y==-1)
        q=trunc(x,y);return (x-q*y if "remainder" in name else q)&MASK
    if name.startswith("native_linux_ewma_"):
        width=32 if "ilp32" in name else 64;mask=(1<<width)-1
        if "_profile_valid" in name:
            p,w=args;return int(p<=30 and w<width)
        if "_read_" in name:
            x,p,w=args;return (x&mask)//(2**p) if p<=30 and w<width else MASK
        i,v,p,w=args
        if p>30 or w>=width:return MASK
        i&=mask;v&=mask
        return (v*2**p)%2**width if i==0 else ((i*(2**w-1)+v*2**p)%2**width)//2**w
    if name.startswith("native_linux_temp_"):
        width=32 if "_ilp32_" in name else 64;suffix="_ilp32_v1" if width==32 else "_direct_v2";op=SLUG.index(name.removeprefix("native_linux_temp_").removesuffix(suffix))
        t,o,m=args;valid,want=temp_model(op,t,o,width)
        return int(valid) if m==0 else want if m==1 else 0
    return base.model(name,args)
def rows(names,oldnames):
    indices={n:i for i,(n,_) in enumerate(names)};rng=random.Random(20261225);counts={}
    # Sample the original pack's independent finite model without re-running its full corpus.
    for _,n,row,want in base.cases(oldnames):
        k=counts.get(n,0);counts[n]=k+1
        if k<8 or k%7==0:yield indices[n],n,row,want
    for idx,(name,sig) in enumerate(names):
        if name in counts:continue
        if name=="native_linux_mask_interval_value_v1":
            args=[(w,h,l) for w in (0,8,16,32,64,128) for h,l in ((0,0),(7,3),(15,0),(31,3),(63,0),(64,0),(1,2),(MASK,0))]
        elif name=="native_linux_mask_interval128_value_v1":
            args=[(m,h,l) for m in (0,1,2) for h,l in ((0,0),(63,0),(63,63),(64,63),(64,64),(127,0),(127,64),(127,127),(128,0),(0,1),(MASK,0))]
        elif name=="native_linux_field_shape_value_v1":
            args=[(m,x) for m in (0,1,2,3) for x in base.WORD_EDGE+(5,9,0x7fff0000)]
        elif name=="native_linux_mask_shape_composed_value_v1":
            args=[(m,w,h,l) for m in (0,1,2,3) for w in (8,32,64,128) for h,l in ((0,0),(7,3),(31,0),(63,32),(64,1),(0,1))]
        elif "dynamic_field" in name:
            args=[(m,x,k) for m in (0,1,3,5,0x8000000000000000,MASK,0xaaaaaaaaaaaaaaaa) for x in base.WORD_EDGE for k in (0,1,2)]
        elif name.startswith("native_linux_div"):
            args=[]
            for x in base.WORD_EDGE:
                for y in (1,2,3,0xffffffff,1<<31,1<<32,1<<63,MASK,(-3)&MASK):
                    if "u64" not in name:
                        dy=signed(y,32 if "_div_s64_" in name else 64)
                        if not dy or (signed(x)==-(1<<63) and dy==-1):continue
                    args.append((x,y))
        elif name.startswith("native_linux_ewma_"):
            width=32 if "ilp32" in name else 64
            pp=(0,1,8,30,31);ww=(0,1,8,width-1,width)
            if "_profile_valid" in name:args=[(p,w) for p in pp for w in ww]
            elif "_read_" in name:args=[(x,p,w) for x in base.WORD_EDGE for p in pp for w in ww]
            else:args=[(i,v,p,w) for i,v in ((0,0),(0,MASK),(1,MASK),(MASK,1),(1<<32,MASK),(MASK,MASK)) for p in pp for w in ww]
        elif name.startswith("native_linux_temp_"):
            width=32 if "_ilp32_" in name else 64;lo=-2**(width-1);hi=2**(width-1)-1
            vals=(0,1,-1,-273150,273150,lo,hi,lo+273150,hi-273150,hi-273650,hi-273200,lo//100,hi//100,lo//1000,hi//1000,lo-1,hi+1)
            offsets=(0,1,-1,lo,hi) if "offset" in name else (0,)
            args=[(x&MASK,y&MASK,m) for x in vals for y in offsets for m in (0,1,2)]
        else:raise AssertionError(name)
        for row in args:yield idx,name,row,model(name,row)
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
            counts[idx]+=1;raw=struct.pack("<7Q",idx,len(row),*row,*([0]*(4-len(row))),want);out.write(raw);h.update(raw)
    assert all(counts)
    return dict(rows=sum(counts),native_calls=len(paths)*sum(counts),by_export={n:counts[i] for i,(n,_) in enumerate(names)},corpus_sha256=h.hexdigest())
