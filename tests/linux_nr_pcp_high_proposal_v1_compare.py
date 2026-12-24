#!/usr/bin/env python3
"""Original PCP high feedback proposal, signed defined-domain model."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
INTMAX=(1<<31)-1
EX="native_linux_nr_pcp_high_proposal_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def oracle(path,scale):
    l=C.CDLL(str(path.resolve()));typ=l.original_scale;typ.restype=C.c_uint64;assert typ()==scale
    f=l.original_high;f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def pack(*args):return struct.pack("<11Q",*args)
def model(raw):
    if len(raw)!=88:return False,MASK,"shape"
    mode,old,lo,hi,batch,bits,count,free,reclaim,below,scale=struct.unpack("<11Q",raw)
    if mode>2 or max(old,lo,hi,batch,count)>INTMAX or lo>hi or bits>65535 or max(free,reclaim,below)>1 or scale>6:return False,MASK,"domain"
    fc=bits-65536 if bits>=32768 else bits
    high=min(max(old,lo),hi);new=high;ret=high
    if not high:ret=0;branch="zero"
    elif free:
        if batch>INTMAX>>scale:return False,MASK,"free-shift-overflow"
        new=max(high-(batch<<scale),lo);ret=0;branch="free"
    elif reclaim:
        if batch>INTMAX>>2:return False,MASK,"reclaim-shift-overflow"
        new=max(high-max(fc,batch),lo);ret=min(batch<<2,new);branch="reclaim"
    elif lo==hi:branch="fixed"
    elif below:
        new=max(high-max(fc,batch),lo);ret=max(count,lo);branch="below"
    elif count>=high:
        need=fc+batch
        if need>INTMAX:return False,MASK,"grow-sum-overflow"
        if high<need:new=min(max(need,lo),hi)
        branch="grow"
    else:branch="keep"
    return True,(1 if mode==2 else new if mode==1 else ret),branch
def cases():
    for scale in range(7):
        limit=INTMAX>>scale
        for old,lo,hi in ((0,0,0),(0,0,100),(0,5,100),(50,10,100),(150,10,100),(50,50,50),(INTMAX,0,INTMAX)):
            for batch in (0,1,10,32768,536870911,536870912,limit,min(INTMAX,limit+1),INTMAX):
                for bits in (0,1,32767,32768,65535):
                    for flags in range(8):
                        free=flags&1;reclaim=flags>>1&1;below=flags>>2&1
                        for mode in range(3):
                            count=0 if mode==0 else min(old,hi) if mode==1 else INTMAX
                            yield pack(mode,old,lo,hi,batch,bits,count,free,reclaim,below,scale)
    # All output modes on the identical snapshot for random values.
    rng=random.Random(20261224)
    for _ in range(16000):
        a,b=sorted((rng.randrange(INTMAX+1),rng.randrange(INTMAX+1)));old=rng.randrange(INTMAX+1);batch=rng.randrange(INTMAX+1);bits=rng.randrange(65536);count=rng.randrange(INTMAX+1);flags=rng.randrange(8);scale=rng.randrange(7)
        for mode in range(3):yield pack(mode,old,a,b,batch,bits,count,flags&1,flags>>1&1,flags>>2&1,scale)
    for idx,bad in ((0,3),(1,INTMAX+1),(2,INTMAX+1),(3,INTMAX+1),(4,INTMAX+1),(5,65536),(6,INTMAX+1),(7,2),(8,2),(9,2),(10,7)):
        for x in (bad,MASK):
            row=[0,50,10,100,20,10,50,0,0,0,5];row[idx]=x;yield pack(*row)
    yield pack(0,50,100,10,1,0,50,0,0,0,5)
    for n in (0,1,87,89,4096):yield b"\x00"*n
def main():
    p=argparse.ArgumentParser()
    for n in ("native","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    for scale in range(7):p.add_argument("--scale-"+str(scale),type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs=[oracle(getattr(a,"scale_"+str(i)),i) for i in range(7)];counts={};profiles=[0]*7;total=0;d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for raw in cases():
            valid,want,branch=model(raw);buf=C.create_string_buffer(raw);got=f(buf,len(raw));assert got==want and buf.raw[:len(raw)]==raw,(raw.hex(),want,got)
            if valid:
                i=struct.unpack_from("<Q",raw,80)[0];assert cs[i](buf,len(raw))==want;profiles[i]+=1
            counts[branch]=counts.get(branch,0)+1;total+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);d.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,actual_original_c_calls_by_scale=profiles,adapter_refusals=total-sum(profiles),branch_counts=counts,sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
