#!/usr/bin/env python3
"""Generic EWMA copied arithmetic, all ILP32 legal compile-time profiles."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
ADD="native_linux_ewma_add_copied_ilp32_v1";READ="native_linux_ewma_read_copied_ilp32_v1";VALID="native_linux_ewma_profile_valid_ilp32_v1";MASK=(1<<64)-1;MOD=1<<32;SIGN=1<<31;LOW=MOD-1
def native(p):
    lib=C.CDLL(str(p));fs=[]
    for n,a in ((ADD,4),(READ,3),(VALID,2)):
        f=getattr(lib,n);f.argtypes=[C.c_uint64]*a;f.restype=C.c_uint64;fs.append(f)
    return fs
def oracle(p):
    lib=C.CDLL(str(p));f=lib.original_value;f.argtypes=[C.c_uint64,C.c_uint64,C.c_uint,C.c_uint,C.c_uint];f.restype=C.c_uint64;return f
def value(mode,row):
    internal,val,p,w=row;valid=p<=30 and w<=31
    internal&=LOW;val&=LOW
    if mode==2:return valid,int(valid)
    if not valid:return False,MASK
    if mode==1:return True,internal//(1<<p)
    scaled=(val*(1<<p))%MOD
    if internal==0:return True,scaled
    # Equivalent combined arbitrary-precision expression, reduction before quotient.
    numerator=(internal*((1<<w)-1)+val*(1<<p))%MOD
    return True,numerator//(1<<w)
def invoke(fs,mode,row):
    i,v,p,w=row
    return fs[0](i,v,p,w) if mode==0 else fs[1](i,p,w) if mode==1 else fs[2](p,w)
def cases():
    edges=[(0,0),(0,LOW),(1,LOW),(LOW,1),(SIGN-1,SIGN),(SIGN,SIGN),(1<<32,MASK),(MASK,MASK)]
    for p in range(31):
        for w in range(32):
            for i,v in edges:
                for mode in (0,1,2):yield mode,(i,v,p,w)
    rng=random.Random(20261224)
    for _ in range(1200):
        row=(rng.getrandbits(64),rng.getrandbits(64),rng.randrange(31),rng.randrange(32))
        for mode in (0,1,2):yield mode,row
    for p,w in ((31,0),(31,31),(0,32),(30,32),(MASK,1),(1,MASK),(MASK,MASK)):
        for i,v in edges:
            for mode in (0,1,2):yield mode,(i,v,p,w)
    for _ in range(200):
        row=(rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64))
        for mode in (0,1,2):yield mode,row
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--baseline",required=True,type=Path);p.add_argument("--rows",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);lib=C.CDLL(str(a.baseline));old=lib.native_linux_ewma_add_copied_v1;old.argtypes=[C.c_uint64]*4;old.restype=C.c_uint64
    counts=[0,0,0];orig=[0,0];refusal=0;profiles=set();h=hashlib.sha256();differences=0;basecalls=0
    with a.corpus.open("wb") as out,a.rows.open("w") as rows:
        for mode,row in cases():
            valid,want=value(mode,row);got=invoke(n,mode,row);assert got==want
            if valid:
                profiles.add(row[2:])
                if mode<2:
                    i,v,p,w=row;rows.write(f"{{{mode},{p},{w},0x{i:x}ULL,0x{v:x}ULL,0x{want:x}ULL}},\n");orig[mode]+=1
                    if mode==0:differences+=((old(i&LOW,v&LOW,p,w)&LOW)!=want);basecalls+=1
            else:refusal+=1
            counts[mode]+=1;b=struct.pack("<6Q",mode,*row,want);out.write(b);h.update(b)
    assert len(profiles)==31*32
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),native_by_mode=counts,original_rows_per_successful_i386_build=sum(orig),original_by_mode=orig,valid_compile_profiles=len(profiles),invalid_adapter_calls=refusal,actual_lp64_baseline_add_calls=basecalls,lp64_truncation_differs=differences,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
