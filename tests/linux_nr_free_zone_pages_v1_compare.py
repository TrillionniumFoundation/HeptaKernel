#!/usr/bin/env python3
"""Copied zonelist bounded aggregate: exact unsigned source semantics."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
EX="native_linux_nr_free_zone_pages_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def oracle(path,types):
    l=C.CDLL(str(path.resolve()));typ=l.original_zone_types;typ.restype=C.c_uint64;assert typ()==types
    f=l.original_aggregate;f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def pack(mode,types,offset,rows):
    return struct.pack("<4Q",mode,types,offset,len(rows))+b"".join(struct.pack("<5Q",*r) for r in rows)
def model(raw):
    if len(raw)<72 or len(raw)>5192:return False,MASK
    mode,types,offset,count=struct.unpack_from("<4Q",raw)
    if mode>1 or types not in (2,5) or offset>=types or not 1<=count<=129 or len(raw)!=32+40*count:return False,MASK
    total=0
    for i in range(count):
        present,idx,managed,high,boost=struct.unpack_from("<5Q",raw,32+40*i)
        if present>1 or idx>=types:return False,MASK
        if present==0:return (True,1 if mode else total) if idx==0 else (False,MASK)
        if idx<=offset:
            w=(high+boost)&MASK
            total=(total+max(managed-w,0))&MASK
    return False,MASK
END=(0,0,0,0,0)
def cases():
    for types in (2,5):
        for offset in range(types):
            for mode in (0,1):
                yield pack(mode,types,offset,[END])
                yield pack(mode,types,offset,[(0,0,MASK,99,MASK),(MASK,MASK,MASK,MASK,MASK)])
                for idx in range(types):
                    for managed in (0,1,2,100,MASK):
                        for high,boost in ((0,0),(1,0),(2,0),(100,0),(MASK,0),(MASK,1),(MASK-1,2),(1,MASK)):
                            yield pack(mode,types,offset,[(1,idx,managed,high,boost),END])
                for n in (2,3,4,128):
                    rows=[(1,i%types,MASK-i,0,0) for i in range(n)]
                    yield pack(mode,types,offset,rows+[END])
                    yield pack(mode,types,offset,list(reversed(rows))+[END])
                    yield pack(mode,types,offset,rows+[END])[:-1]
                yield pack(mode,types,offset,[(1,types-1,0,0,0),(0,0,0,0,0),(1,offset,MASK,0,0)])
                yield pack(mode,types,offset,[(1,types,1,0,0),END])
                yield pack(mode,types,offset,[(2,offset,1,0,0),END])
                yield pack(mode,types,offset,[(0,1,0,0,0),END])
                yield pack(mode,types,offset,[(1,offset,10,0,0)])
    rng=random.Random(20261224)
    for _ in range(5000):
        types=rng.choice((2,5));offset=rng.randrange(types);n=rng.randrange(0,33);rows=[(1,rng.randrange(types),*(rng.getrandbits(64) for _ in range(3))) for i in range(n)]
        rows.append((0,0,*(rng.getrandbits(64) for _ in range(3))))
        if rng.randrange(3)==0:rows.extend([(MASK,MASK,MASK,MASK,MASK)]*rng.randrange(0,4))
        for mode in (0,1):yield pack(mode,types,offset,rows)
    for h in ((2,2,0,1),(0,3,0,1),(0,2,2,1),(0,5,5,1),(0,2,0,0),(0,2,0,130),(0,2,0,MASK)):
        yield struct.pack("<4Q",*h)+struct.pack("<5Q",*END)
    for n in (0,1,31,32,71,73,5193):yield b"\x00"*n
def main():
    p=argparse.ArgumentParser()
    for n in ("native","min","max","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs={2:oracle(a.min,2),5:oracle(a.max,5)};counts=[0,0,0,0];dig=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for raw in cases():
            valid,want=model(raw);buf=C.create_string_buffer(raw);got=f(buf,len(raw));assert got==want and buf.raw[:len(raw)]==raw,(len(raw),want,got)
            if valid:
                types=struct.unpack_from("<Q",raw,8)[0];assert cs[types](buf,len(raw))==want;counts[1 if types==2 else 2]+=1
            else:counts[3]+=1
            counts[0]+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);dig.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=counts[0],actual_original_minimal_zones=counts[1],actual_original_five_zones=counts[2],adapter_refusals=counts[3],sha256=dig.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
