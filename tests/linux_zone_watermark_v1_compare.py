#!/usr/bin/env python3
"""Independent mathematical snapshot oracle and exact original C comparison."""
import argparse,ctypes as C,hashlib,json,mmap,random,struct
from pathlib import Path
MAX=(1<<63)-1;MIN=-(1<<63);MASK=(1<<64)-1
RESERVES=568;MIN_RESERVE=32;NON_BLOCK=16;OOM=8;CMA=128;HA=512
SIZE=272
def w0(mode=1,cma=0,order=0,flags=0,free=100,mark=20,reserve=5,high=4,cfree=7,minmark=10,boost=0,areas=None):
    a=list(areas or [(0,0)]*11);assert len(a)==11
    return struct.pack("<34Q",mode,cma,order,flags,free&MASK,mark,reserve,high,cfree,minmark,boost,0,*[x for p in a for x in p])
def model(raw):
    if len(raw)!=SIZE:return MASK
    w=struct.unpack("<34Q",raw);mode,cma,order,flags,free,mark,reserve,high,cfree,minmark,boost,r=w[:12]
    if mode>2 or cma>1 or order>10 or flags>0xffffffff or any(x>MAX for x in (mark,reserve,high,cfree,minmark)) or r or any(w[i]>63 for i in range(13,34,2)):return MASK
    free=free if free<=MAX else free-(1<<64)
    unusable=(1<<order)-1
    if not flags&RESERVES:unusable+=high
    if cma and not flags&CMA:unusable+=cfree
    if unusable>MAX:return MASK
    if mode==0:return unusable
    def check(m):
        available=free-unusable
        if not MIN<=available<=MAX:return MASK
        if flags&MIN_RESERVE:
            m-=m//2
            if flags&NON_BLOCK:m-=m//4
        if flags&OOM:m-=m//2
        threshold=m+reserve
        if threshold>MAX:return MASK
        if available<=threshold:return 0
        if order==0:return 1
        access=7|(16 if cma and flags&CMA else 0)|(8 if flags&(HA|OOM) else 0)
        return int(any(w[12+2*i] and w[13+2*i]&access for i in range(order,11)))
    if mode==1:return check(mark)
    if order==0 and max(free-unusable,0)>mark+reserve:return 1
    v=check(mark)
    if v:return v
    if order==0 and flags&MIN_RESERVE and boost and not flags&3:return check(minmark)
    return 0
def native(path):
    f=C.CDLL(str(path.resolve())).native_linux_zone_watermark_v1;f.argtypes=[C.c_void_p,C.c_uint64];f.restype=C.c_uint64;return f
def oracle(path):
    f=C.CDLL(str(path.resolve())).linux_zone_watermark_oracle;f.argtypes=[C.c_void_p];f.restype=C.c_uint64;return f
def directed():
    # Actual flags across both compile configurations and all orders.
    fs=[0,8,16,32,128,512]
    for cma in (0,1):
        for selector in range(32):
            flags=sum(bit for i,bit in enumerate(fs[1:]) if selector>>i&1)
            for order in range(11):
                a=[(0,0)]*11;a[order]=(1,7)
                base=w0(0,cma,order,flags);u=model(base)
                m=20
                if flags&MIN_RESERVE:
                    m-=m//2
                    if flags&NON_BLOCK:m-=m//4
                if flags&OOM:m-=m//2
                for f in (u+m+5-1,u+m+5,u+m+5+1):
                    yield w0(1,cma,order,flags,f,areas=a)
                    yield w0(2,cma,order,flags,f,areas=a)
                yield base
    # Every free-list mask on every order, count zero vs nonzero, ignored isolation.
    for cma in (0,1):
        for flags in (0,CMA,HA,OOM,CMA|HA):
            for order in range(1,11):
                for mask in range(64):
                    for nr in (0,1):
                        a=[(0,0)]*11;a[order]=(nr,mask)
                        yield w0(1,cma,order,flags,1<<20,areas=a)
                # Earlier orders do not satisfy the request; later ones do.
                a=[(0,0)]*11;a[order-1]=(1,7);yield w0(1,cma,order,flags,1<<20,areas=a)
                if order<10:
                    a[order+1]=(1,7);yield w0(2,cma,order,flags,1<<20,areas=a)
    # Signed pages, exact min fallback / boost, integer divisions and flags unrelated to this predicate.
    for mode in (0,1,2):
        for cma in (0,1):
            for flags in (0,8,16,32,48,128,512,32|1,32|2,32|4,0xffffffff):
                for f in (MIN,MIN+1,-1024,-1,0,1,9,10,11,20,21,50,MAX-1,MAX):
                    for boost in (0,1):
                        yield w0(mode,cma,0,flags,f,mark=21,reserve=1,high=1,cfree=1,minmark=5,boost=boost)
    # Wide representable and adapter-refused arithmetic.
    for mark,res,high,cfree in ((MAX,0,0,0),(MAX,1,0,0),(MAX-1,1,0,0),(0,MAX,0,0),(0,0,MAX,0),(0,0,MAX,1),(0,0,MAX-1,1),(1,0,1,MAX)):
        for mode in (0,1,2):
            for cma in (0,1):
                for f in (MIN,-1,0,MAX):yield w0(mode,cma,0,0,f,mark,res,high,cfree)
    good=w0()
    for l in (0,1,31,271,273,512):yield good[:l]+b"\0"*max(0,l-SIZE)
    for index,value in ((0,3),(1,2),(2,11),(3,1<<32),(5,1<<63),(6,1<<63),(7,1<<63),(8,1<<63),(9,1<<63),(11,1),(13,64),(33,1<<63)):
        b=bytearray(good);struct.pack_into("<Q",b,index*8,value);yield bytes(b)
def random_rows():
    rng=random.Random(2026122401)
    for i in range(4096):
        mode=rng.randrange(3);cma=rng.randrange(2);order=rng.randrange(11);flags=rng.randrange(1<<12)
        a=[(rng.choice((0,1,2,MAX,MASK)),rng.randrange(64)) for _ in range(11)]
        yield w0(mode,cma,order,flags,rng.randrange(-10000,100000),rng.randrange(100000),rng.randrange(10000),rng.randrange(10000),rng.randrange(10000),rng.randrange(10000),rng.choice((0,1,128)),a)
def check_guards(f):
    lib=C.CDLL(None);lib.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];lib.mprotect.restype=C.c_int
    page=mmap.PAGESIZE;n=0
    for raw in (w0(),w0(2,1,10,CMA,10000,areas=[(1,16)]*11),w0(1,0,0,0,MIN),b"",b"\0"*271,b"\0"*273):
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
    p=argparse.ArgumentParser();p.add_argument("--native",type=Path,required=True);p.add_argument("--cma",type=Path,required=True);p.add_argument("--no-cma",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    f=native(a.native);cs=[oracle(a.no_cma),oracle(a.cma)]
    count=0;c_count=[0,0];invalid=0;status={};h=hashlib.sha256()
    for raw in (*directed(),*random_rows()):
        buf=C.create_string_buffer(b"\xa5"*16+raw+b"\x5a"*16);before=bytes(buf);addr=C.addressof(buf)+16
        expect=model(raw);got=f(addr,len(raw))
        assert got==expect,(count,got,expect,raw.hex())
        assert bytes(buf)==before
        if expect!=MASK:
            cfg=struct.unpack_from("<Q",raw,8)[0];ref=cs[cfg](addr);assert ref==expect,(count,ref,expect,raw.hex());c_count[cfg]+=1
        else:invalid+=1
        count+=1;h.update(struct.pack("<Q",got));h.update(raw)
        mode=struct.unpack_from("<Q",raw)[0] if len(raw)>=8 else -1;key=str(mode)+":"+("adapter_refused" if got==MASK else "valid")
        status[key]=status.get(key,0)+1
    result=dict(status="PASS",native_cases=count,original_c_cases=c_count,adapter_invalid=invalid,mode_counts=status,readonly_guard_cases=check_guards(f),comparison_sha256=h.hexdigest())
    a.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(json.dumps(result))
if __name__=="__main__":main()
