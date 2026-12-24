#!/usr/bin/env python3
"""Original watermark setup immutable scalar output and wide unsigned model."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
INTMAX=(1<<31)-1
EX="native_linux_zone_wmark_setup_proposal_v1"
def bind(path,name):
    f=getattr(C.CDLL(str(path.resolve())),name);f.argtypes=[C.c_uint64]*6;f.restype=C.c_uint64;return f
def native(path):return bind(path,EX)
def oracle(path):return bind(path,"original_setup")
def valid(args):
    mode,minfree,managed,lowmem,scale,special=args
    return mode<=5 and minfree<=INTMAX and lowmem>0 and 1<=scale<=3000 and special<=1
def model(args):
    if not valid(args):return MASK
    mode,minfree,managed,lowmem,scale,special=args
    tmp=((minfree//4)*managed&MASK)//lowmem
    minimum=min(128,max(32,managed//1024)) if special else tmp
    q,r=divmod(managed,10000)
    delta=max(tmp//4,(q*scale+r*scale//10000)&MASK)
    return ((minimum+delta*mode)&MASK) if mode<=3 else 0 if mode==4 else 1
def cases():
    for minfree in (0,1,3,4,1024,65536,INTMAX):
        for managed in (0,1,32767,32768,131071,131072,1<<63,MASK):
            for lowmem in (1,2,9999,10000,(1<<63)-1,1<<63,(1<<63)+1,MASK):
                for scale in (1,10,999,1000,2999,3000):
                    for special in (0,1):
                        for mode in range(6):yield mode,minfree,managed,lowmem,scale,special
    rng=random.Random(20261224)
    for _ in range(8192):
        row=(rng.randrange(INTMAX+1),rng.getrandbits(64),rng.randrange(1,1<<64),rng.randrange(1,3001),rng.randrange(2))
        for mode in range(6):yield (mode,*row)
    for idx,bad in ((0,6),(1,INTMAX+1),(3,0),(4,0),(4,3001),(5,2)):
        for x in ((bad,MASK) if idx!=3 else (0,)):
            row=[0,1024,32768,1,10,0];row[idx]=x;yield tuple(row)
def main():
    p=argparse.ArgumentParser()
    for n in ("native","movable","highmem","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs=[oracle(a.movable),oracle(a.highmem)];counts=[0,0,0];d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for row in cases():
            want=model(row);got=f(*row);assert got==want,(row,want,got)
            if valid(row):
                assert all(c(*row)==want for c in cs), (row,want,[c(*row) for c in cs]);counts[1]+=1
            else:counts[2]+=1
            counts[0]+=1;record=struct.pack("<7Q",*row,want);file.write(record);d.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=counts[0],actual_original_c_calls_per_profile=counts[1],adapter_refusals=counts[2],sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
