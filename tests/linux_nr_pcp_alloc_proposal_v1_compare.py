#!/usr/bin/env python3
"""Original PCP allocation count/high/alloc-factor immutable proposal."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
INTMAX=(1<<31)-1
EX="native_linux_nr_pcp_alloc_proposal_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def oracle(path,scale):
    l=C.CDLL(str(path.resolve()));s=l.original_scale;s.restype=C.c_uint64;assert s()==scale
    f=l.original_alloc;f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def pack(*row):return struct.pack("<10Q",*row)
def model(raw):
    if len(raw)!=80:return False,MASK,"shape"
    mode,old,lo,hi,base,count,order,factor,scale,below=struct.unpack("<10Q",raw)
    if mode>3 or max(old,lo,hi,base,count)>INTMAX or lo>hi or order>10 or factor>255 or scale>6 or below>1:return False,MASK,"domain"
    high=min(max(old,lo),hi)
    if high<base:
        batch=1;branch="disabled"
    else:
        if order:batch=base;branch="higher-order"
        else:
            if factor>=32:return False,MASK,"shift-count-overflow"
            if base>INTMAX>>factor:return False,MASK,"shift-value-overflow"
            batch=base<<factor;branch="order0"
        if lo!=hi and not below:
            if high+batch>INTMAX:return False,MASK,"high-add-overflow"
            high=min(high+batch,hi)
        if not order:
            spare=max(high-count-base,base)
            if batch<=spare and factor<scale:factor+=1;branch="order0-increment"
            batch=min(batch,spare)
        if batch>1:batch=max(batch>>order,2)
    return True,(batch,high,factor,1)[mode],branch
def cases():
    for scale in range(7):
        for old,lo,hi in ((0,0,0),(0,0,100),(0,1,100),(10,0,100),(100,10,100),(50,50,50),(INTMAX,0,INTMAX)):
            for base in (0,1,2,7,63,536870911,INTMAX):
                for count in (0,10,INTMAX):
                    for order in (0,1,2,10):
                        for factor in (0,1,5,6,7,30,31,32,255):
                            for below in (0,1):
                                for mode in range(4):yield pack(mode,old,lo,hi,base,count,order,factor,scale,below)
    rng=random.Random(20261224)
    for _ in range(10000):
        lo,hi=sorted((rng.randrange(INTMAX+1),rng.randrange(INTMAX+1)));old=rng.randrange(INTMAX+1);base=rng.randrange(INTMAX+1);count=rng.randrange(INTMAX+1);order=rng.randrange(11);factor=rng.randrange(256);scale=rng.randrange(7);below=rng.randrange(2)
        for mode in range(4):yield pack(mode,old,lo,hi,base,count,order,factor,scale,below)
    for i,bad in ((0,4),(1,INTMAX+1),(2,INTMAX+1),(3,INTMAX+1),(4,INTMAX+1),(5,INTMAX+1),(6,11),(7,256),(8,7),(9,2)):
        for x in (bad,MASK):
            row=[0,10,0,100,3,5,0,1,5,0];row[i]=x;yield pack(*row)
    yield pack(0,10,100,10,3,5,0,1,5,0)
    for n in (0,1,79,81,4096):yield b"\x00"*n
def main():
    p=argparse.ArgumentParser()
    for n in ("native","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in range(7):p.add_argument("--scale-"+str(i),type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs=[oracle(getattr(a,"scale_"+str(i)),i) for i in range(7)];profiles=[0]*7;total=0;branches={};d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for raw in cases():
            valid,want,branch=model(raw);buf=C.create_string_buffer(raw);got=f(buf,len(raw));assert got==want and buf.raw[:len(raw)]==raw,(raw.hex(),want,got)
            if valid:
                scale=struct.unpack_from("<Q",raw,64)[0];assert cs[scale](buf,len(raw))==want;profiles[scale]+=1
            branches[branch]=branches.get(branch,0)+1;total+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);d.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,actual_original_c_calls_by_scale=profiles,adapter_refusals=total-sum(profiles),branch_counts=branches,sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
