#!/usr/bin/env python3
"""Original per-node NUMA ratio proposal, wrap before divide per zone."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
MASK=(1<<64)-1
EX="native_linux_numa_ratio_proposal_route_v1"
def native(path):
    f=getattr(C.CDLL(str(path.resolve())),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def scalar(path,name):
    f=getattr(C.CDLL(str(path.resolve())),name);f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;return f
def oracle(path,types):
    l=C.CDLL(str(path.resolve()));s=l.original_zone_types;s.restype=C.c_uint64;assert s()==types
    f=l.original_route;f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def contribution(managed,ratio):
    return ((managed*ratio)&MASK)//100 if ratio<=100 else MASK
def pack(mode,types,node,unmapped,slab,rows):
    return struct.pack("<6Q",mode,types,len(rows),node,unmapped,slab)+b"".join(struct.pack("<"+"Q"*types,*r) for r in rows)
def model(raw):
    if len(raw)<64 or len(raw)>816:return False,MASK
    mode,types,nodes,node,u,s=struct.unpack_from("<6Q",raw)
    if mode>2 or types not in (2,3,5,6) or not 1<=nodes<=16 or node>=nodes or max(u,s)>100 or len(raw)!=48+8*types*nodes:return False,MASK
    if mode==2:return True,1
    ratio=s if mode else u
    vals=struct.unpack_from("<"+"Q"*types,raw,48+8*node*types)
    return True,sum(contribution(v,ratio) for v in vals)&MASK
def scalar_cases():
    for r in range(101):
        vals={0,1,2,99,100,101,1<<31,1<<63,MASK,MASK-1}
        if r:
            near=MASK//r;vals.update(x for x in (near-1,near,near+1) if 0<=x<=MASK)
        for v in sorted(vals):yield v,r
    rng=random.Random(20261224)
    for _ in range(20000):yield rng.getrandbits(64),rng.randrange(101)
    for ratio in (101,255,MASK):yield 1,ratio
def cases():
    for types in (2,3,5,6):
        for n in (1,2,16):
            for kind in (0,1,2,3):
                rows=[tuple(0 if kind==0 else 1 if kind==1 else MASK if kind==2 else 100*(i+j+1) for j in range(types)) for i in range(n)]
                for target in (0,n-1):
                    for u,s in ((0,100),(1,99),(50,50),(100,0),(10,30)):
                        for mode in range(3):yield pack(mode,types,target,u,s,rows)
        for mode,node,u,s in ((3,0,0,0),(0,1,0,0),(0,0,101,0),(0,0,0,101),(0,0,MASK,0)):
            yield pack(mode,types,node,u,s,[tuple(1 for _ in range(types))])
    rng=random.Random(20261225)
    for _ in range(3000):
        types=rng.choice((2,3,5,6));n=rng.randrange(1,17);rows=[tuple(rng.getrandbits(64) for _ in range(types)) for _ in range(n)];target=rng.randrange(n);u=rng.randrange(101);s=rng.randrange(101)
        for mode in range(3):yield pack(mode,types,target,u,s,rows)
    for n in (0,1,47,63,65,817):yield b"\x00"*n
    for h in ((0,4,1,0,0,0),(0,2,0,0,0,0),(0,2,17,0,0,0)):yield struct.pack("<6Q",*h)+b"\x00"*16
def main():
    p=argparse.ArgumentParser()
    for n in ("native","provider","output","corpus","scalar-corpus"):p.add_argument("--"+n,type=Path,required=True)
    for i in (2,3,5,6):p.add_argument("--zone-"+str(i),type=Path,required=True)
    a=p.parse_args();f=native(a.native);g=scalar(a.provider,"native_linux_numa_ratio_contribution_v1");cs={i:oracle(getattr(a,"zone_"+str(i)),i) for i in (2,3,5,6)};sc={i:scalar(getattr(a,"zone_"+str(i)),"original_contribution") for i in (2,3,5,6)}
    scalar_n=scalar_c=scalar_refused=0
    with a.scalar_corpus.open("wb") as scalar_file:
        for managed,ratio in scalar_cases():
            want=contribution(managed,ratio);assert g(managed,ratio)==want
            if ratio<=100:assert all(c(managed,ratio)==want for c in sc.values());scalar_c+=1
            else:scalar_refused+=1
            scalar_file.write(struct.pack("<3Q",managed,ratio,want));scalar_n+=1
    total=refused=0;counts={i:0 for i in cs};d=hashlib.sha256()
    with a.corpus.open("wb") as file:
        for raw in cases():
            valid,want=model(raw);buf=C.create_string_buffer(raw);got=f(buf,len(raw));assert got==want and buf.raw[:len(raw)]==raw,(len(raw),want,got)
            if valid:
                types=struct.unpack_from("<Q",raw,8)[0];assert cs[types](buf,len(raw))==want;counts[types]+=1
            else:refused+=1
            total+=1;record=struct.pack("<QQ",len(raw),want)+raw;file.write(record);d.update(record)
    a.output.write_text(json.dumps(dict(actual_scalar_calls=scalar_n,actual_scalar_original_c_calls_per_profile=scalar_c,scalar_adapter_refusals=scalar_refused,actual_route_calls=total,actual_original_c_by_profile=counts,route_adapter_refusals=refused,sha256=d.hexdigest()),sort_keys=True)+"\n")
if __name__=="__main__":main()
