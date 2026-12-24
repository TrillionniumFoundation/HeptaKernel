#!/usr/bin/env python3
"""Original claim/steal prefix consumer, pure HIA provider and complete route."""
import argparse,ctypes as C,hashlib,json,mmap,random,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_migrate_fallback_v1_compare as policy
MASK=(1<<64)-1
def row(mode=0,order=0,block=9,mt=1,disabled=0,flags=0,dma=0,areas=None):
    ar=list(areas or [(0,0)]*11);return struct.pack("<30Q",mode,order,block,mt,disabled,flags,dma,0,*[w for x in ar for w in x])
def model(raw):
    if len(raw)!=240:return MASK
    w=struct.unpack("<30Q",raw);mode,order,block,mt,disabled,flags,dma,z=w[:8]
    if mode>1 or order>10 or block>10 or mt>2 or disabled>1 or flags>0xffffffff or dma>1 or z or any(w[i]>63 for i in range(9,30,2)):return MASK
    minimum=block if not mode and dma and flags&256 and order<block else order
    indices=range(10,minimum-1,-1) if mode==0 else range(order,11)
    count=0
    for i in indices:
        count+=1;res=policy.fallback(i,block,mt,(1 if mode==0 else 0)|(disabled<<1)|4,w[8+2*i],w[9+2*i])
        kind=res&255
        if kind==0:return (count<<24)|((res>>8)<<16)|(i<<8)
        if kind==2:return (count<<24)|(255<<16)|(i<<8)|2
        assert kind==1
    return (count<<24)|(255<<16)|(255<<8)|1
def cases():
    for mode in (0,1):
        for order in range(11):
            for block in range(11):
                for mt in range(3):
                    for disabled in (0,1):
                        for dma in (0,1):
                            for flag in (0,256):
                                yield row(mode,order,block,mt,disabled,flag,dma)
                                a=[(1,7)]*11;yield row(mode,order,block,mt,disabled,flag,dma,a)
                                a=[(0,7)]*11;a[order]=(1,7);yield row(mode,order,block,mt,disabled,flag,dma,a)
                                a=[(0,7)]*11;a[10-order]=(1,7);yield row(mode,order,block,mt,disabled,flag,dma,a)
    rng=random.Random(2026122404)
    for i in range(8192):
        a=[(rng.choice((0,1,MASK)),rng.randrange(64)) for _ in range(11)]
        yield row(rng.randrange(2),rng.randrange(11),rng.randrange(11),rng.randrange(3),rng.randrange(2),rng.randrange(1<<12),rng.randrange(2),a)
    # One candidate at every position: original descending/ascending order,
    # mask priority, no-fragment gating and NOCLAIM before empty.
    for mode in (0,1):
        for idx in range(11):
            for m in range(64):
                a=[(0,7)]*11;a[idx]=(1,m);yield row(mode,0,9,1,0,256,1,a);yield row(mode,0,9,1,0,256,0,a)
    good=row()
    for n in (0,1,239,241):yield good[:n]+b"\0"*max(n-240,0)
    for i,x in ((0,2),(1,11),(2,11),(3,3),(4,2),(5,1<<32),(6,2),(7,1),(9,64),(29,64)):
        b=bytearray(good);struct.pack_into("<Q",b,i*8,x);yield bytes(b)
def native(path):
    f=C.CDLL(str(path.resolve())).native_linux_migrate_fallback_route_v1;f.argtypes=[C.c_void_p,C.c_uint64];f.restype=C.c_uint64;return f
def oracle(path):
    f=C.CDLL(str(path.resolve())).linux_fallback_route_original;f.argtypes=[C.c_void_p,C.c_void_p];f.restype=C.c_uint64;return f
def guards(f):
    lib=C.CDLL(None);lib.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];lib.mprotect.restype=C.c_int
    page=mmap.PAGESIZE;n=0
    for raw in (row(),row(1,3,9,2,1,256,1,[(1,7)]*11),row(0,0,10,1,0,256,1),b"",b"\0"*239,b"\0"*241):
        for end in (False,True):
            m=mmap.mmap(-1,page*3);start=C.addressof(C.c_char.from_buffer(m))
            assert lib.mprotect(start,page,0)==lib.mprotect(start+2*page,page,0)==0
            p=start+page if not end else start+2*page-len(raw)
            if raw:C.memmove(p,raw,len(raw))
            assert lib.mprotect(start+page,page,1)==0
            assert f(p,len(raw))==model(raw)
            if raw:assert C.string_at(p,len(raw))==raw
            m.close();n+=1
    return n
def main():
    assert __debug__
    p=argparse.ArgumentParser()
    for n in ("route","provider","dma32","no-dma32","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();f=native(a.route);pr=policy.native(a.provider)[1];cs=[oracle(a.no_dma32),oracle(a.dma32)]
    count=valid=invalid=0;status={};digest=hashlib.sha256()
    for raw in cases():
        b=C.create_string_buffer(b"\xa1"*16+raw+b"\x5b"*16);base=C.addressof(b)+16;before=bytes(b)
        want=model(raw);got=f(base,len(raw));assert got==want,(count,got,want,raw.hex())
        if want!=MASK:
            cfg=int.from_bytes(raw[48:56],"little");old=cs[cfg](base,None);mixed=cs[cfg](base,C.cast(pr,C.c_void_p))
            assert old==mixed==want,(count,old,mixed,want,raw.hex());valid+=1
        else:invalid+=1
        assert bytes(b)==before
        count+=1;key="invalid" if got==MASK else str(got&255);status[key]=status.get(key,0)+1
        digest.update(struct.pack("<Q",got));digest.update(raw)
    assert set(status)=={"0","1","2","invalid"}
    r=dict(status="PASS",actual_native_route_calls=count,actual_original_c_consumer_calls=valid,actual_c_consumer_native_provider_calls=valid,adapter_refusals=invalid,route_results=status,actual_readonly_guard_cases=guards(f),comparison_sha256=digest.hexdigest())
    a.output.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n");print(json.dumps(r))
if __name__=="__main__":main()
