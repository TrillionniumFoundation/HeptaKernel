#!/usr/bin/env python3
"""Exact scalar original nr_pcp_free and reversed runtime clamp."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
INTMAX=(1<<31)-1
EX="native_linux_nr_pcp_free_v1"
def bind(path,name):
    f=getattr(C.CDLL(str(path.resolve())),name);f.argtypes=[C.c_uint64]*6;f.restype=C.c_uint64;return f
def native(path):return bind(path,EX)
def oracle(path,scale):
    lib=C.CDLL(str(path.resolve()));s=lib.original_scale;s.restype=C.c_uint64;assert s()==scale
    return bind(path,"original_free")
def model(row):
    count,batch,high,bits,free,scale=row
    if max(count,batch,high)>INTMAX or bits>65535 or free>1 or scale>6:return False,MASK,"domain"
    if free:
        if batch>INTMAX>>scale:return False,MASK,"shift-overflow"
        return True,min(count,batch<<scale),"free"
    if high<batch:return True,1,"disabled"
    f=bits-65536 if bits>=32768 else bits;upper=high-batch
    # The actual original __clamp is ordered: upper comparison first.
    result=upper if f>=upper else batch if f<=batch else f
    return True,result,"reversed" if upper<batch else "normal"
def cases():
    for scale in range(7):
        bound=INTMAX>>scale
        for batch in (0,1,2,3,7,32,63,32767,32768,bound,min(INTMAX,bound+1),INTMAX):
            for high in (0,max(0,batch-1),batch,min(INTMAX,batch+1),min(INTMAX,2*batch-1),min(INTMAX,2*batch),INTMAX):
                if high<0:continue
                for count in (0,1,batch,INTMAX):
                    for bits in (0,1,2,7,32767,32768,65535):
                        for free in (0,1):yield count,batch,high,bits,free,scale
    rng=random.Random(20261224)
    for _ in range(24000):
        yield rng.randrange(INTMAX+1),rng.randrange(INTMAX+1),rng.randrange(INTMAX+1),rng.randrange(65536),rng.randrange(2),rng.randrange(7)
    for i,bad in ((0,INTMAX+1),(1,INTMAX+1),(2,INTMAX+1),(3,65536),(4,2),(5,7)):
        for v in (bad,MASK):
            row=[100,10,20,20,0,5];row[i]=v;yield tuple(row)
def main():
    p=argparse.ArgumentParser()
    for n in ("native","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in range(7):p.add_argument("--scale-"+str(i),type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs=[oracle(getattr(a,"scale_"+str(i)),i) for i in range(7)];profiles=[0]*7;total=0;branches={};d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for row in cases():
            valid,want,branch=model(row);got=f(*row);assert got==want,(row,want,got)
            if valid:assert cs[row[-1]](*row)==want;profiles[row[-1]]+=1
            branches[branch]=branches.get(branch,0)+1;total+=1;record=struct.pack("<7Q",*row,want);file.write(record);d.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,actual_original_c_calls_by_scale=profiles,adapter_refusals=total-sum(profiles),branch_counts=branches,sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
