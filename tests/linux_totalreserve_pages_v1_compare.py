#!/usr/bin/env python3
"""Original reserve aggregate on a copied finite node/zone snapshot."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
EX="native_linux_totalreserve_pages_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def oracle(path,types):
    l=C.CDLL(str(path.resolve()));typ=l.original_zone_types;typ.restype=C.c_uint64;assert typ()==types
    f=l.original_proposal;f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def pack(mode,types,target,zone,rows):
    p=struct.pack("<5Q",mode,types,len(rows),target,zone)
    return p+b"".join(struct.pack("<Q",present)+b"".join(struct.pack("<8Q",*z) for z in zs) for present,zs in rows)
def terminator(types):return (0,[(0,)*8]*types)
def model(raw):
    if len(raw)<176 or len(raw)>5616:return False,MASK
    mode,types,slots,target,zone=struct.unpack_from("<5Q",raw)
    if mode>5 or types not in (2,5) or not 1<=slots<=17 or target>=slots or zone>=types:return False,MASK
    sel=mode%3
    if (sel==0 and target!=0) or (sel!=2 and zone!=0):return False,MASK
    stride=8+types*64
    if len(raw)!=40+slots*stride:return False,MASK
    result=0
    for i in range(slots):
        off=40+i*stride;present=struct.unpack_from("<Q",raw,off)[0]
        if present>1:return False,MASK
        if present==0:
            if sel and target>=i:return False,MASK
            return True,1 if mode>=3 else result
        if sel and i!=target:continue
        for j in range(types):
            if sel==2 and j!=zone:continue
            managed,high,boost,*res=struct.unpack_from("<8Q",raw,off+8+64*j)
            r=next((res[k] for k in range(types-1,j,-1) if res[k]),0)
            result=(result+min((r+high+boost)&MASK,managed))&MASK
    return False,MASK
def all_modes(types,rows):
    n=next((i for i,x in enumerate(rows) if not x[0]),0)
    for mode in (0,3):yield pack(mode,types,0,0,rows)
    for k in range(n):
        for mode in (1,4):yield pack(mode,types,k,0,rows)
        for z in range(types):
            for mode in (2,5):yield pack(mode,types,k,z,rows)
def cases():
    for types in (2,5):
        end=terminator(types);zero=[(0,)*8]*types
        yield from all_modes(types,[end])
        yield from all_modes(types,[end,(MASK,[(MASK,)*8]*types)])
        for i in range(types):
            for managed in (0,1,100,MASK):
                for high,boost in ((0,0),(1,0),(MASK,0),(MASK,1),(100,10)):
                    for res in ((0,)*5,(1,2,3,4,5),(5,4,3,2,1),(1,0,3,0,0),(MASK,0,0,0,0),(0,MASK,0,0,0),(0,0,0,0,MASK)):
                        zs=list(zero);zs[i]=(managed,high,boost,*res)
                        yield from all_modes(types,[(1,zs),end])
        for n in (1,2,16):
            rows=[(1,[(MASK,0,0,*([MASK]*5))]*types) for _ in range(n)]+[end]
            yield from all_modes(types,rows)
            # Two-zone/cross-node totals wrap, also legitimate UINT64_MAX.
            rows=[(1,[(MASK, MASK, 0,0,0,0,0,0)]*types) for _ in range(n)]+[end]
            yield from all_modes(types,rows)
        for rows in ([(1,zero)],[(2,zero),end],[(1,zero),end,(2,zero)]):
            yield pack(0,types,0,0,rows)
        for mode,target,zone in ((6,0,0),(0,1,0),(1,0,1),(2,0,types),(1,1,0),(2,1,0),(4,1,0),(5,1,0)):
            yield pack(mode,types,target,zone,[(1,zero),end])
    rng=random.Random(20261224)
    for _ in range(4000):
        types=rng.choice((2,5));n=rng.randrange(1,17)
        rows=[(1,[tuple(rng.getrandbits(64) if rng.randrange(4) else 0 for _ in range(8)) for _ in range(types)]) for _ in range(n)]+[terminator(types)]
        mode=rng.randrange(6);sel=mode%3;target=rng.randrange(n) if sel else 0;zone=rng.randrange(types) if sel==2 else 0
        yield pack(mode,types,target,zone,rows)
    for n in (0,1,40,175,177,5617):yield b"\x00"*n
    for h in ((0,3,1,0,0),(0,2,0,0,0),(0,2,18,0,0),(0,2,MASK,0,0)):
        yield struct.pack("<5Q",*h)+b"\x00"*136
def main():
    p=argparse.ArgumentParser()
    for n in ("native","min","max","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs={2:oracle(a.min,2),5:oracle(a.max,5)};counts=[0,0,0,0];d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for raw in cases():
            valid,want=model(raw);buf=C.create_string_buffer(raw);got=f(buf,len(raw));assert got==want and buf.raw[:len(raw)]==raw,(len(raw),want,got)
            if valid:
                types=struct.unpack_from("<Q",raw,8)[0];assert cs[types](buf,len(raw))==want;counts[1 if types==2 else 2]+=1
            else:counts[3]+=1
            counts[0]+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);d.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=counts[0],actual_original_minimal_zones=counts[1],actual_original_five_zones=counts[2],adapter_refusals=counts[3],sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
