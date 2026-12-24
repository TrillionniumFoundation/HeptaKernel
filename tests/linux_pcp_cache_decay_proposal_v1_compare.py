#!/usr/bin/env python3
"""Copied original cache policy and decay pre-drain arithmetic."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
INTMAX=(1<<31)-1
CACHE="native_linux_pcp_cache_slice_policy_v1"
DECAY="native_linux_pcp_decay_proposal_v1"
def bind(path,names):
    l=C.CDLL(str(path.resolve()));fs=tuple(getattr(l,n) for n in names)
    for f,k in zip(fs,(2,6)):f.argtypes=[C.c_uint64]*k;f.restype=C.c_uint64
    return fs
def native(path):return bind(path,(CACHE,DECAY))
def oracle(path,scale):
    l=C.CDLL(str(path.resolve()));s=l.original_scale;s.restype=C.c_uint64;assert s()==scale
    return bind(path,("original_cache","original_decay"))
def model(mode,row):
    if mode==0:
        size,batch=row
        if size>0xffffffff or batch>INTMAX//3:return False,MASK,"domain"
        return True,int((size>>12)>3*batch),"cache"
    out,high,lo,count,batch,scale=row
    if out>3 or max(high,lo,count,batch)>INTMAX or scale>6:return False,MASK,"domain"
    if high>lo:
        if batch>INTMAX>>scale:return False,MASK,"shift-overflow"
        proposed=max(count-(batch<<scale),high-(high>>3),lo)
        todo=proposed>lo;branch="decay"
    else:proposed=high;todo=False;branch="unchanged"
    return True,(proposed,(count-proposed)&0xffffffff,int(todo),1)[out],branch
def cases():
    for b in (0,1,2,31,63,349525,349526,715827881,715827882,715827883,INTMAX):
        for size in (0,1,4095,4096,0xffffffff,1<<32,max(0,3*b*4096-1),3*b*4096,3*b*4096+1,3*b*4096+4096):
            if size<=MASK:yield 0,(size,b)
    rng=random.Random(20261224)
    for _ in range(10000):yield 0,(rng.randrange(1<<32),rng.randrange(INTMAX+1))
    for scale in range(7):
        limit=INTMAX>>scale
        for high,lo in ((0,0),(0,1),(1,0),(7,0),(8,0),(9,1),(100,10),(100,100),(INTMAX,0),(INTMAX,INTMAX)):
            for batch in (0,1,7,63,limit,min(INTMAX,limit+1),INTMAX):
                for count in (0,high,INTMAX):
                    for mode in range(4):yield 1,(mode,high,lo,count,batch,scale)
    for _ in range(10000):
        high,lo,count,batch=(rng.randrange(INTMAX+1) for _ in range(4));scale=rng.randrange(7)
        for mode in range(4):yield 1,(mode,high,lo,count,batch,scale)
    for i,b in ((0,4),(1,INTMAX+1),(2,INTMAX+1),(3,INTMAX+1),(4,INTMAX+1),(5,7)):
        for x in (b,MASK):
            row=[0,100,10,20,7,5];row[i]=x;yield 1,tuple(row)
    yield 0,(MASK,1);yield 0,(1,MASK)
def main():
    p=argparse.ArgumentParser()
    for n in ("native","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in range(7):p.add_argument("--scale-"+str(i),type=Path,required=True)
    a=p.parse_args();fs=native(a.native);cs=[oracle(getattr(a,"scale_"+str(i)),i) for i in range(7)];total=cache=decay=refused=0;branches={};d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for mode,row in cases():
            valid,want,branch=model(mode,row);got=fs[mode](*row);assert got==want,(mode,row,want,got)
            if valid:
                if mode==0:assert all(c[0](*row)==want for c in cs);cache+=1
                else:assert cs[row[-1]][1](*row)==want;decay+=1
            else:refused+=1
            branches[branch]=branches.get(branch,0)+1;total+=1;record=struct.pack("<8Q",mode,*row,*([0]*(6-len(row))),want);file.write(record);d.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,actual_original_cache_calls_per_scale=cache,actual_original_decay_calls=decay,adapter_refusals=refused,branch_counts=branches,sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
