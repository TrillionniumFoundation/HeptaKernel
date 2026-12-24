#!/usr/bin/env python3
"""Original lowmem matrix copied per-cell value and validity."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
INTMAX=(1<<31)-1
EX="native_linux_lowmem_reserve_matrix_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def oracle(path,types):
    l=C.CDLL(str(path.resolve()));typ=l.original_zone_types;typ.restype=C.c_uint64;assert typ()==types
    f=l.original_matrix;f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def pack(mode,types,i,j,managed,ratios,old):
    return struct.pack("<39Q",mode,types,i,j,*managed,*ratios,*old)
def model(raw):
    if len(raw)!=312:return False,MASK
    mode,types,i,j,*tail=struct.unpack("<39Q",raw)
    managed,ratios,old=tail[:5],tail[5:10],tail[10:]
    if mode>1 or types not in (2,5) or i>=types or j>=types or any(r>INTMAX for r in ratios[:types]):return False,MASK
    if mode:return True,1
    if j<=i:return True,old[5*i+j]
    if not ratios[i] or not managed[i]:return True,0
    return True,(sum(managed[i+1:j+1])&MASK)//ratios[i]
def cells(types,managed,ratios,old):
    for i in range(types):
        for j in range(types):
            for mode in (0,1):yield pack(mode,types,i,j,managed,ratios,old)
def cases():
    rng=random.Random(20261224)
    for types in (2,5):
        old=tuple((MASK-k) if k%2 else k for k in range(25))
        for m in ((0,)*5,(1,)*5,(MASK,)*5,(1,MASK,2,MASK,1),(MASK,0,1,MASK,0),(0,100,0,100,0),(1,2,3,4,5)):
            for r in ((0,)*5,(1,)*5,(2,)*5,(3,)*5,(INTMAX,)*5,(0,1,2,INTMAX,0),(1,0,1,0,1)):
                yield from cells(types,m,r,old)
        for _ in range(360):
            managed=tuple(rng.getrandbits(64) if rng.randrange(4) else 0 for _ in range(5))
            ratios=tuple(rng.randrange(INTMAX+1) if rng.randrange(4) else 0 for _ in range(5))
            old=tuple(rng.getrandbits(64) for _ in range(25));yield from cells(types,managed,ratios,old)
        for i in range(types):
            for bad in (INTMAX+1,MASK):
                r=[1]*5;r[i]=bad
                for mode in (0,1):yield pack(mode,types,0,0,[1]*5,r,old)
        for mode,t,i,j in ((2,types,0,0),(0,3,0,0),(0,types,types,0),(0,types,0,types)):
            yield pack(mode,t,i,j,[1]*5,[1]*5,old)
    for n in (0,1,40,311,313,4096):yield b"\x00"*n
def main():
    p=argparse.ArgumentParser()
    for n in ("native","min","max","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs={2:oracle(a.min,2),5:oracle(a.max,5)};counts=[0,0,0,0];digest=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for raw in cases():
            valid,want=model(raw);buf=C.create_string_buffer(raw);got=f(buf,len(raw));assert got==want and buf.raw[:len(raw)]==raw,(len(raw),want,got)
            if valid:
                types=struct.unpack_from("<Q",raw,8)[0];assert cs[types](buf,len(raw))==want;counts[1 if types==2 else 2]+=1
            else:counts[3]+=1
            counts[0]+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);digest.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=counts[0],actual_original_five_zones=counts[2],actual_original_minimal_zones=counts[1],adapter_refusals=counts[3],sha256=digest.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
