#!/usr/bin/env python3
"""Original min_free_kbytes proposal and exact existing native sqrt provider."""
import argparse,ctypes as C,hashlib,json,math,random,struct
from pathlib import Path
MASK=(1<<64)-1
INTMAX=(1<<31)-1
UNSET=(1<<32)-1
EX="native_linux_min_free_kbytes_proposal_v1"
def bind(path,name,arity):
    f=getattr(C.CDLL(str(path.resolve())),name);f.argtypes=[C.c_uint64]*arity;f.restype=C.c_uint64;return f
def native(path):return bind(path,EX,4)
def oracle(path):return bind(path,"original_proposal",4)
def model(row):
    mode,pages,user,current=row
    if mode>3 or current>INTMAX or (user>INTMAX and user!=UNSET):return False,MASK
    root=math.isqrt((pages*64)&MASK)
    narrowed=root-(1<<32) if root>INTMAX else root
    us=-1 if user==UNSET else user
    update=narrowed>us
    proposed=min(max(narrowed,128),262144) if update else current
    return True,(proposed,int(update),root,1)[mode]
def cases():
    pages={0,1,2,63,64,65,127,128,129,1024,1<<56,(1<<56)-1,(1<<56)+1,1<<58,(1<<58)-1,(1<<58)+1,MASK,MASK-1}
    for root in (0,1,127,128,129,262143,262144,262145,INTMAX-1,INTMAX,INTMAX+1,INTMAX+2,UNSET-1,UNSET):
        v=(root*root)//64
        pages.update(x for x in (v-1,v,v+1) if 0<=x<=MASK)
    for p in sorted(pages):
        for user in (UNSET,0,1,127,128,129,262143,262144,262145,INTMAX):
            for current in (0,1024,INTMAX):
                for mode in range(4):yield mode,p,user,current
    rng=random.Random(20261224)
    for _ in range(12000):
        p=rng.getrandbits(64);user=rng.choice((UNSET,rng.randrange(INTMAX+1)));current=rng.randrange(INTMAX+1)
        for mode in range(4):yield mode,p,user,current
    for idx,bad in ((0,4),(2,INTMAX+1),(2,UNSET-1),(3,INTMAX+1)):
        for v in (bad,MASK):
            row=[0,10,0,1024];row[idx]=v;yield tuple(row)
def roots():
    yield from (0,1,2,3,MASK,MASK-1,MASK-2,1<<63,(1<<63)-1,(1<<63)+1)
    for k in (1,2,3,127,128,65535,65536,INTMAX-1,INTMAX,INTMAX+1,UNSET-1,UNSET):
        yield from (x for x in (k*k-1,k*k,k*k+1) if 0<=x<=MASK)
    rng=random.Random(20261225)
    for _ in range(20000):yield rng.getrandbits(64)
def main():
    p=argparse.ArgumentParser()
    for n in ("native","provider","original","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();f=native(a.native);orig=oracle(a.original);sqrt=bind(a.provider,"native_linux_int_sqrt64_v1",1);croot=bind(a.original,"original_sqrt",1);count=original=refused=0;d=hashlib.sha256()
    nroot=0
    for x in roots():assert sqrt(x)==croot(x)==math.isqrt(x);nroot+=1
    with a.corpus.open("wb") as file:
        for row in cases():
            valid,want=model(row);got=f(*row);assert got==want,(row,want,got)
            if valid:assert orig(*row)==want;original+=1
            else:refused+=1
            record=struct.pack("<5Q",*row,want);file.write(record);d.update(record);count+=1
    a.output.write_text(json.dumps(dict(actual_native_calls=count,actual_original_c_calls=original,adapter_refusals=refused,actual_existing_sqrt64_native_original_python_cases=nroot,sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
