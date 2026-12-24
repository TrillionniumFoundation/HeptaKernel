#!/usr/bin/env python3
"""Explicit copied integer fields, independent floor division model."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
NAME="native_linux_calendar_subday_copied_value_v1";MASK=(1<<64)-1
def native(path):
    lib=C.CDLL(str(path));f=getattr(lib,NAME);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;return f
def sign(x,n):
    x&=(1<<n)-1
    return x if x<1<<(n-1) else x-(1<<n)
def model(raw,off,mode):
    if mode>5:return 0
    if mode==0:return 1
    d,r=divmod(sign(raw,64)+sign(off,32),86400)
    h,mr=divmod(r,3600);m,s=divmod(mr,60)
    return (d,h,m,s,(d+4)%7)[mode-1]&MASK
def cases():
    rng=random.Random(20261224)
    secs={0,1,-1,59,60,3599,3600,86399,86400,-86401,-86400,-86399,-(1<<63),(1<<63)-1}
    for d in (-106751991167300,-1000000,-719468,-1,0,1,719468,1000000,106751991167300):
        secs|={d*86400+k for k in (-1,0,1) if -(1<<63)<=d*86400+k<(1<<63)}
    offs={0,1,-1,59,60,-60,3600,-3600,86399,86400,-86400,-86401,(1<<31)-1,-(1<<31),(1<<32),MASK}
    pairs={(s,o) for s in secs for o in offs}
    pairs|={(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1400)}
    for t,o in sorted(pairs):
        for mode in range(6):yield t&MASK,o&MASK,mode
    for mode in (6,7,MASK):
        for t,o in ((0,0),(MASK,MASK),(1<<63,1<<31)):yield t,o,mode
def main():
    p=argparse.ArgumentParser()
    for opt in ("native","original","output","corpus"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();f=native(a.native);lib=C.CDLL(str(a.original));c=lib.original_subday;c.argtypes=[C.c_uint64]*3;c.restype=C.c_uint64
    total=orig=day=valid=bad=wide=0;h=hashlib.sha256();min_day=0;max_day=0
    with a.corpus.open("wb") as out:
        for r,o,m in cases():
            want=model(r,o,m);got=f(r,o,m);assert got==want,(r,o,m,want,got)
            total+=1
            if m>5:bad+=1
            elif m==0:valid+=1
            elif m==1:
                day+=1;d=sign(want,64);min_day=min(min_day,d);max_day=max(max_day,d);wide+=abs(d)>106751991167300
            else:
                assert c(r,o,m)==want,(r,o,m,want,c(r,o,m));orig+=1
            b=struct.pack("<4Q",r,o,m,want);out.write(b);h.update(b)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,original_c_calls=orig,day_model_calls=day,validity_only=valid,adapter_refusals=bad,normalized_day_outside_previous_date_adapter=wide,min_day=min_day,max_day=max_day,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
