#!/usr/bin/env python3
"""Full copied zone iteration to original watermark scalar proposal."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
import linux_zone_wmark_setup_proposal_v1_compare as scalar
MASK=scalar.MASK
INTMAX=scalar.INTMAX
EX="native_linux_zone_wmark_setup_route_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def oracle(path,types):
    l=C.CDLL(str(path.resolve()));typ=l.original_zone_types;typ.restype=C.c_uint64;assert typ()==types
    f=l.original_route;f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def special(types,index):
    movable=types-(2 if types>=5 else 1)
    highmem=1 if types==3 else 3 if types==6 else -1
    return int(index in (movable,highmem))
def pack(mode,types,node,target,minfree,scale,rows):
    return struct.pack("<7Q",mode,types,len(rows),node,target,minfree,scale)+b"".join(struct.pack("<"+"Q"*types,*r) for r in rows)
def parse(raw):
    if len(raw)<72 or len(raw)>824:return None
    mode,types,nodes,node,target,minfree,scale=struct.unpack_from("<7Q",raw)
    if mode>5 or types not in (2,3,5,6) or not 1<=nodes<=16 or node>=nodes or target>=types or minfree>INTMAX or not 1<=scale<=3000:return None
    if len(raw)!=56+8*types*nodes:return None
    values=struct.unpack_from("<"+"Q"*(types*nodes),raw,56)
    aggregate=sum(v for i,v in enumerate(values) if not special(types,i%types))&MASK
    return (mode,minfree,values[node*types+target],aggregate,scale,special(types,target))
def model(raw):
    a=parse(raw)
    return scalar.model(a) if a is not None else MASK
def cases():
    for types in (2,3,5,6):
        for nodes in (1,2,16):
            for kind in range(5):
                rows=[]
                for i in range(nodes):
                    rows.append(tuple(0 if kind==0 else 1 if kind==1 else MASK if kind==2 else MASK if special(types,j) else (i+1)*(j+1)*32768 if kind==3 else (i+j+1)*10000 for j in range(types)))
                for node in (0,nodes-1):
                    for zone in range(types):
                        for mode in range(6):yield pack(mode,types,node,zone,INTMAX if kind==2 else 1024,3000 if kind==2 else 10,rows)
        rows=[tuple(MASK if special(types,j) else 0 for j in range(types))]
        for mode in range(6):yield pack(mode,types,0,0,1024,10,rows)
        rows=[tuple(MASK if j==0 else 0 for j in range(types)),tuple(1 if j==0 else 0 for j in range(types))]
        for mode in range(6):yield pack(mode,types,1,0,1024,10,rows)
        for mode,node,zone,minfree,scale in ((6,0,0,0,1),(0,1,0,0,1),(0,0,types,0,1),(0,0,0,INTMAX+1,1),(0,0,0,0,0),(0,0,0,0,3001)):
            yield pack(mode,types,node,zone,minfree,scale,[tuple(1 for _ in range(types))])
    rng=random.Random(20261224)
    for _ in range(4000):
        types=rng.choice((2,3,5,6));n=rng.randrange(1,17);rows=[tuple(rng.getrandbits(64) if rng.randrange(4) else 0 for _ in range(types)) for _ in range(n)]
        node=rng.randrange(n);zone=rng.randrange(types);minfree=rng.randrange(INTMAX+1);scale=rng.randrange(1,3001)
        for mode in range(6):yield pack(mode,types,node,zone,minfree,scale,rows)
    for n in (0,1,55,71,73,825):yield b"\x00"*n
    for h in ((0,4,1,0,0,0,1),(0,2,0,0,0,1,1),(0,2,17,0,0,1,1)):
        yield struct.pack("<7Q",*h)+b"\x00"*16
def main():
    p=argparse.ArgumentParser()
    for n in ("native","zone-2","zone-3","zone-5","zone-6","output","corpus"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();f=native(a.native);cs={i:oracle(getattr(a,"zone_"+str(i)),i) for i in (2,3,5,6)};counts={i:0 for i in cs};refused=zero=total=0;dig=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for raw in cases():
            args=parse(raw);want=model(raw);buf=C.create_string_buffer(raw);got=f(buf,len(raw));assert got==want and buf.raw[:len(raw)]==raw,(args,want,got)
            if args is not None and scalar.valid(args):
                types=struct.unpack_from("<Q",raw,8)[0];assert cs[types](buf,len(raw))==want;counts[types]+=1
            else:
                refused+=1
                if args is not None and args[3]==0:
                    types=struct.unpack_from("<Q",raw,8)[0];assert cs[types](buf,len(raw))==MASK;zero+=1
            total+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);dig.update(record)
    a.output.write_text(json.dumps(dict(actual_native_calls=total,actual_original_calls_by_zone_profile=counts,adapter_refusals=refused,actual_guarded_zero_denominator_c_refusals=zero,sha256=dig.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
