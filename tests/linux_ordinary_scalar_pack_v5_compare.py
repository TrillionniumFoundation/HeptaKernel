#!/usr/bin/env python3
"""Bounded actual gate32 ordinary scalar/tuple independent mathematics."""
import hashlib,struct,random,re
from pathlib import Path
import linux_ordinary_scalar_pack_v4_compare as prior
MASK=(1<<64)-1;LOW32=(1<<32)-1;MIN64=-(1<<63);MAX64=(1<<63)-1
bind=prior.bind
def signed(v,w=64):
    v%=2**w;return v if v<2**(w-1) else v-2**w
def trunc(a,b):return (abs(a)//abs(b))*(-1 if (a<0)!=(b<0) else 1)
def model(name,args):
    if name.startswith("native_linux_div_u64_"):
        a,b=args;b&=LOW32;assert b;return a%b if "remainder" in name else a//b
    if name.startswith("native_linux_wide_product_"):
        a,b,c=args;v=a*b+c
        return (v>>64)&MASK if "_high_" in name else v&MASK
    if name.startswith("native_linux_check_"):
        a,b=args
        if "_shl_" in name:
            s=signed(b)
            if "_result_" in name:return (a<<s)&MASK if 0<=s<64 else a
            if not 0<=s<64:return 1
            if "_i64_" in name:
                a=signed(a);return int(a<0 or not MIN64<=a*(2**s)<=MAX64)
            return int(a*(2**s)>MASK)
        si="_i64_" in name
        if si:a=signed(a);b=signed(b)
        v=a+b if "_add_" in name else a-b if "_sub_" in name else a*b
        return int(not (MIN64 if si else 0)<=v<=(MAX64 if si else MASK))
    if name.startswith("native_linux_closest_"):
        desc="_desc" in name;x=signed(args[0]);v=tuple(signed(a) for a in args[1:])
        if tuple(sorted(v,reverse=desc))!=v:return MASK
        order=list(reversed(range(len(v)))) if desc else list(range(len(v)))
        def chk(x):
            if not MIN64<=x<=MAX64:raise OverflowError
            return x
        try:
            for l,h in zip(order,order[1:]):
                mid=trunc(chk(v[l]+v[h]),2)
                if x<=mid:
                    return h if chk(v[h]-x)<chk(x-v[l]) else l
            return order[-1]
        except OverflowError:return MASK
    if name=="native_linux_linear_range_count_array2_value_v1":
        l0,h0,l1,h1=[x&LOW32 for x in args[:4]];n=args[4]
        if n>2:return MASK
        if n==0:return 0
        a=(h0-l0+1)&LOW32
        if not a or n==1:return a
        b=(h1-l1+1)&LOW32
        if not b:return 0
        s=signed(a,32)+signed(b,32);return s&LOW32 if -(1<<31)<=s<(1<<31) else MASK
    if name.startswith("native_linux_linear_range_"):
        op=name.removeprefix("native_linux_linear_range_").removesuffix("_v1")
        if op=="count":
            l,h=args[0]&LOW32,args[1]&LOW32;p=args[2]
            return MASK if p>1 else (h-l+1)&LOW32 if p else 0
        m,l,h,s=[x&LOW32 for x in args[:4]];mx=(m+(h-l)*s)&LOW32;ok=1<<32;found=1<<33
        if op=="max":return mx
        q=args[4]&LOW32
        if op=="get":return ok|((m+(q-l)*s)&LOW32) if l<=q<=h else 0
        if op=="low":
            if m>q:return 0
            if mx<q:return ok|h
            return ok|found|((l+((q-m)//s if s else 0))&LOW32)
        if op=="high":
            if mx<q:return 0
            if m>q:return ok|l
            v=h if not s else (l+(((q-m+s-1)&LOW32)//s))&LOW32
            return ok|found|v
        if m>q:return l
        if mx<q:return h
        return (l+((q-m)//s if s else 0))&LOW32
    if name=="native_linux_copied_bitmap_weight4_value_v1":
        *ws,bits=args
        return MASK if bits>256 else (sum(w<<(64*i) for i,w in enumerate(ws))&((1<<bits)-1)).bit_count()
    if name.startswith("native_linux_copied_pair_"):
        a,b,c,d,bits=args
        if bits>128:return MASK
        left=a+(b<<64);right=c+(d<<64);v=left&~right if "andnot" in name else left&right
        return (v&((1<<bits)-1)).bit_count()
    raise AssertionError(name)
def rows(names,oldnames,oldexports):
    idx={n:i for i,(n,_) in enumerate(names)}
    previous=[(n,sig) for n,sig in names if n in oldexports];counts={}
    for _,n,row,want in prior.rows(previous,oldnames):
        k=counts.get(n,0);counts[n]=k+1
        if k<7 or k%4==0:yield idx[n],n,row,want
    rng=random.Random(20261225);edge=(0,1,2,MASK,0xffffffff,1<<32,1<<63,MAX64,0x5555555555555555)
    for i,(name,sig) in enumerate(names):
        if name in oldexports:continue
        if name.startswith("native_linux_div_u64_"):
            args=[(a,b) for a in edge for b in (1,2,3,LOW32,1<<31,0x100000001)]
        elif name.startswith("native_linux_wide_product_"):
            args=[(a,b,c) for a in edge for b in edge for c in (0,1,MASK)]
        elif name.startswith("native_linux_check_"):
            args=[(a,b) for a in edge for b in ((0,1,2,31,32,63,64,MASK,1<<63) if "_shl_" in name else edge)]
        elif name.startswith("native_linux_closest_"):
            k=len(sig["params"])-1;desc="_desc" in name;args=[]
            for x in (-8,-1,0,1,8,MIN64,MAX64):
                for vals in ((-5,-1,2,5),(MIN64,MIN64,-1,MAX64),(MIN64,0,1,MAX64),(1,1,1,1),(2,-1,4,0)):
                    v=tuple(sorted(vals[:k],reverse=desc))
                    args.append(tuple(z&MASK for z in (x,*v)))
                    args.append(tuple(z&MASK for z in (x,*tuple(reversed(v)))))
            for _ in range(24):
                v=tuple(sorted((rng.randint(-20,20) for _ in range(k)),reverse=desc));args.append(tuple(z&MASK for z in (rng.randint(-30,30),*v)))
        elif name=="native_linux_linear_range_count_array2_value_v1":
            args=[(*r,n) for r in ((0,0,0,1),(1,0,0,LOW32),(0,0x7ffffffe,0,0),(0,LOW32-1,0,2),(0,0xffffffff,0,1),(LOW32,0,3,2)) for n in (0,1,2,3,MASK)]
        elif name.startswith("native_linux_linear_range_"):
            op=name.removeprefix("native_linux_linear_range_").removesuffix("_v1")
            if op=="count":args=[(l,h,p) for l,h in ((0,0),(0,LOW32),(1,0),(LOW32,0),(4,9)) for p in (0,1,2,MASK)]
            else:
                ranges=((0,0,2,1),(1,4,3,0),(LOW32,0,1,1),(5,2,8,3),(0,0,LOW32,LOW32),(10,0,3,0))
                args=[r if op=="max" else (*r,q) for r in ranges for q in (0,1,2,4,5,10,15,LOW32)]
        elif name=="native_linux_copied_bitmap_weight4_value_v1":
            args=[(*r,bits) for r in ((0,0,0,0),(MASK,MASK,MASK,MASK),(1,1<<63,0,MASK),(0xaaaaaaaaaaaaaaaa,0x5555555555555555,1,2)) for bits in (0,1,63,64,65,127,128,129,191,192,193,255,256,257,MASK)]
        elif name.startswith("native_linux_copied_pair_"):
            args=[(*r,bits) for r in ((0,0,0,0),(MASK,MASK,MASK,MASK),(MASK,MASK,0,0),(1,1<<63,1,0),(0xaaaaaaaaaaaaaaaa,0x5555555555555555,1,2)) for bits in (0,1,63,64,65,127,128,129,MASK)]
        else:raise AssertionError(name)
        for row in args:yield i,name,row,model(name,row)
def compare(paths,names,oldnames,oldexports,output):
    fs=[bind(p,names) for p in paths];h=hashlib.sha256();counts=[0]*len(names)
    with output.open("wb") as out:
        for idx,name,row,want in rows(names,oldnames,oldexports):
            assert all((f[idx](*row)&MASK)==want for f in fs),(name,row,want)
            counts[idx]+=1;raw=struct.pack("<8Q",idx,len(row),*row,*([0]*(5-len(row))),want);out.write(raw);h.update(raw)
    assert all(counts)
    return dict(rows=sum(counts),native_calls=len(paths)*sum(counts),by_export={n:counts[i] for i,(n,_) in enumerate(names)},corpus_sha256=h.hexdigest())
