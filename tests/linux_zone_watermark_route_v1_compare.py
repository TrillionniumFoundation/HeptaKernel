#!/usr/bin/env python3
"""Original call-site slice / original C and native predicate / typed HIA route."""
import argparse,ctypes as C,hashlib,json,mmap,random,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_zone_watermark_v1_compare as p
MAX=p.MAX;MASK=p.MASK
def setword(raw,index,value):
    b=bytearray(raw);struct.pack_into("<Q",b,index*8,value);return bytes(b)
def triplet(below=0,cma=0,order=0,flags=0,free=100,wmarks=(10,20,40,60),boost=0,reserve=5,high=4,cfree=7,areas=None):
    control=struct.pack("<7Q",below,*wmarks,boost,0)
    base=p.w0(2,cma,order,flags,free,mark=0,reserve=reserve,high=high,cfree=cfree,minmark=wmarks[0],boost=boost,areas=areas)
    return control,setword(base,5,(wmarks[2]+boost)&MASK),setword(base,5,(wmarks[flags&3]+boost)&MASK)
def model(c,h,s):
    if len(c)!=56 or len(h)!=272 or len(s)!=272:return MASK
    below,*w,boost,res=struct.unpack("<7Q",c)
    if below>1 or any(x>MAX for x in (*w,boost)) or res:return MASK
    a=struct.unpack("<34Q",h);b=struct.unpack("<34Q",s)
    if h[:40]!=s[:40] or h[48:]!=s[48:] or a[0]!=2 or a[3]>0xffffffff or a[9]!=w[0] or a[10]!=boost:return MASK
    selected=w[a[3]&3]+boost;high=w[2]+boost
    if high>MAX or selected>MAX or a[5]!=high or b[5]!=selected:return MASK
    calls=0
    if not below:
        q=p.model(h);calls+=1
        if q==MASK:return MASK
        if q:return 1|(calls<<16)
        below=1
    q=p.model(s);calls+=1
    if q==MASK:return MASK
    return (1 if q else 2)|(below<<8)|(calls<<16)
def cases():
    for cfg in (0,1):
        for below in (0,1):
            for order in range(11):
                for selector in range(32):
                    flags=sum(bit for i,bit in enumerate((8,16,32,128,512)) if selector>>i&1)
                    for markidx in range(4):
                        for free in (0,15,40,65,1<<20):
                            a=[(0,0)]*11;a[order]=(1,7)
                            yield triplet(below,cfg,order,flags|markidx,free,boost=5,areas=a)
    rng=random.Random(2026122402)
    for i in range(4096):
        w=tuple(rng.randrange(1,1000) for j in range(4));a=[(rng.choice((0,1,MAX)),rng.randrange(64)) for j in range(11)]
        yield triplet(rng.randrange(2),rng.randrange(2),rng.randrange(11),rng.randrange(1<<12),rng.randrange(-100,10000),w,rng.randrange(100),rng.randrange(100),rng.randrange(100),rng.randrange(100),a)
    # Early high success must not speculate the unused selected predicate.
    yield triplet(0,0,0,3,MAX,(0,1,0,MAX),0,MAX-100,0,0)
    yield triplet(1,0,0,3,MAX,(0,1,0,MAX),0,MAX-100,0,0)
    # Conversely, previous below-high bypasses high predicate even if its
    # signed normal threshold would be out of adapter range.
    yield triplet(0,0,0,0,MAX,(0,1,MAX,2),0,1,0,0)
    yield triplet(1,0,0,0,MAX,(0,1,MAX,2),0,1,0,0)
    for v in (triplet(0,1,0,0,100),triplet(1,0,0,2,0),triplet(0,0,1,0,1<<20,areas=[(1,7)]*11)):
        c,h,s=v
        for k,x in ((0,2),(1,1<<63),(3,1<<63),(5,1<<63),(6,1)):
            yield setword(c,k,x),h,s
        for k,x in ((0,1),(1,2),(2,11),(3,1<<32),(5,MAX),(9,MAX),(10,MAX),(11,1),(13,64),(33,1<<63)):
            yield c,setword(h,k,x),s
            yield c,h,setword(s,k,x)
            if k!=5:yield c,setword(h,k,x),setword(s,k,x)
        for cut in (0,1,55,57):yield c[:cut]+b"\0"*max(0,cut-56),h,s
        for cut in (0,1,271,273):
            yield c,h[:cut]+b"\0"*max(0,cut-272),s;yield c,h,s[:cut]+b"\0"*max(0,cut-272)
def load_route(path):
    f=C.CDLL(str(path.resolve())).native_linux_zone_watermark_route_v1;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint64;return f
def check_guards(f):
    libc=C.CDLL(None);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
    page=mmap.PAGESIZE;count=0
    for raw in (triplet(),triplet(1,1,0,128,-1),triplet(0,1,10,512,10000,areas=[(1,8)]*11),(b"",b"",b"")):
        for end in (False,True):
            maps=[];args=[]
            for x in raw:
                m=mmap.mmap(-1,page*3);base=C.addressof(C.c_char.from_buffer(m));assert libc.mprotect(base,page,0)==libc.mprotect(base+2*page,page,0)==0
                at=base+2*page-len(x) if end else base+page
                if x:C.memmove(at,x,len(x))
                assert libc.mprotect(base+page,page,1)==0
                maps.append(m);args.extend((at,len(x)))
            assert f(*args)==model(*raw)
            for i,x in enumerate(raw):
                if x:assert C.string_at(args[2*i],len(x))==x
            for m in maps:m.close()
            count+=1
    return count
def main():
    assert __debug__
    q=argparse.ArgumentParser()
    for n in ("route","route-c","provider","cma","no-cma","output"):q.add_argument("--"+n,type=Path,required=True)
    a=q.parse_args();route=load_route(a.route);native=p.native(a.provider);cs=[p.oracle(a.no_cma),p.oracle(a.cma)]
    croute=C.CDLL(str(a.route_c.resolve())).linux_zone_route_original;croute.argtypes=[C.c_void_p]*4;croute.restype=C.c_uint64
    count=valid=invalid=0;status={};digest=hashlib.sha256()
    for rows in cases():
        guards=[C.create_string_buffer(b"\xa1"*16+x+b"\x5b"*16) for x in rows];before=[bytes(x) for x in guards];ptr=[C.addressof(x)+16 for x in guards]
        args=[v for i,x in enumerate(rows) for v in (ptr[i],len(x))]
        want=model(*rows);got=route(*args);assert got==want,(count,got,want,[x.hex() for x in rows])
        if want!=MASK:
            config=int.from_bytes(rows[1][8:16],"little")
            old=croute(ptr[0],ptr[1],C.cast(cs[config],C.c_void_p),None)
            mixed=croute(ptr[0],ptr[1],None,C.cast(native,C.c_void_p))
            assert old==mixed==want,(count,old,mixed,want,[x.hex() for x in rows]);valid+=1
        else:invalid+=1
        assert before==[bytes(x) for x in guards]
        count+=1;status[str(got)]=status.get(str(got),0)+1;digest.update(struct.pack("<Q",got));[digest.update(x) for x in rows]
    assert set(status)=={str(v) for v in (65537,65793,65794,131329,131330,MASK)}
    r=dict(status="PASS",actual_native_route_cases=count,actual_original_c_consumer_cases=valid,actual_c_consumer_native_predicate_cases=valid,adapter_refusals=invalid,route_results=status,actual_readonly_guard_cases=check_guards(route),comparison_sha256=digest.hexdigest())
    a.output.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n");print(json.dumps(r))
if __name__=="__main__":main()
