#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Byte-exact bounded RAM file differential and mutation tests."""
import ctypes, hashlib, json, mmap, random, struct, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
Q=struct.Struct("<QQQ")
R=struct.Struct("<QQQQ")
MAX=(1<<64)-1
B=b'X'
def state(g,size,pos,storage): return Q.pack(g,size,pos)+storage
def oracle(req,st,cap):
    def reject(c): return c,R.pack(c,0,0,0),st
    if cap<32: return 1,b'',st
    if len(req)<24 or not 24<=len(st)<=4120: return reject(2)
    op,expected,n=Q.unpack_from(req)
    g,size,pos=Q.unpack_from(st)
    storage=len(st)-24
    if op>1 or n>4096 or size>storage or pos>storage: return reject(2)
    if len(req)!=24+(n if op else 0): return reject(2)
    if expected!=g: return reject(5)
    moved=min(n,storage-pos if op else max(0,size-pos))
    if not moved:
        if op and n: return reject(7)
        return 0,R.pack(0,0,pos,g),st
    if not op and cap<32+moved: return 1,b'',st
    if g==MAX: return reject(6)
    data=bytearray(st[24:])
    end=pos+moved
    if op:
        if pos>size: data[size:pos]=bytes(pos-size)
        data[pos:end]=req[24:24+moved]
        size=max(size,end)
        payload=b''
    else: payload=bytes(data[pos:end])
    return 0,R.pack(0,moved,end,g+1)+payload,state(g+1,size,end,bytes(data))
def check(fn,req,st,cap=4128):
    a=B*3+req+B*8
    src=ctypes.create_string_buffer(a,len(a))
    dest=ctypes.create_string_buffer(B*(cap+14),cap+14)
    live=ctypes.create_string_buffer(B*7+st+B*5,len(st)+12)
    rc,out,after=oracle(req,st,cap)
    got=fn(ctypes.addressof(src)+3,len(req),ctypes.addressof(dest)+5,cap,ctypes.addressof(live)+7,len(st))
    assert (got,dest.raw,live.raw,src.raw)==(rc,B*5+out+B*(cap+9-len(out)),B*7+after+B*5,a),(got,rc,req[:24].hex(),st[:24].hex(),cap)
    return after
def edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,6*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
        base=ctypes.addressof(ctypes.c_char.from_buffer(m))
        q=Q.pack(1,9,4)+b'ABCD'; st=state(9,1,4,b'z'*8)
        rq,out,live=base+ps-len(q),base+3*ps-32,base+5*ps-len(st)
        ctypes.memmove(rq,q,len(q));ctypes.memmove(live,st,len(st))
        assert prot(base,ps,mmap.PROT_READ)==0
        for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
        rc,rep,after=oracle(q,st,32)
        assert fn(rq,len(q),out,32,live,len(st))==rc
        assert ctypes.string_at(out,32)==rep and ctypes.string_at(live,len(st))==after
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,out,32,base+5*ps,0)==2
    return 3
def campaign(fn):
    calls=0
    for g in (0,1,MAX-1,MAX):
        for capacity in (0,1,8,64,4096):
            for size in (0,capacity//2,capacity,capacity+1):
                for pos in (0,capacity//2,capacity,capacity+1):
                    st=state(g,size,pos,bytes([0xA5])*capacity)
                    for op in (0,1,2):
                        for n in (0,1,7,4096,4097):
                            payload=bytes([0x5A])*n if op==1 and n<=4096 else b''
                            for expected in (g,(g+1)&MAX):
                                q=Q.pack(op,expected,n)+payload
                                for cap in (0,31,32,33,4128):
                                    check(fn,q,st,cap);calls+=1
    for qlen in range(33):
        for slen in (0,23,24,25,4120,4121):
            st=(state(1,0,0,b'Z'*4096)+b'Z')[:slen]
            check(fn,(Q.pack(0,1,0)+b'Z'*9)[:qlen],st);calls+=1
    rng=random.Random(0x92)
    for _ in range(80):
        st=state(1,0,0,bytes(rng.randrange(256) for _ in range(128)))
        for i in range(100):
            g,size,pos=Q.unpack_from(st)
            # External seek fixture, not an implementation of llseek.
            st=state(g,size,rng.randrange(129),st[24:])
            op=rng.randrange(2);n=rng.randrange(160)
            q=Q.pack(op,g,n)+(bytes(rng.randrange(256) for _ in range(n)) if op else b'')
            st=check(fn,q,st,rng.choice([32,64,4128]));check(fn,q,st);calls+=2
    return calls+edges(fn)
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def build(compiler,source,out):
    obj=out.with_suffix(".o")
    with source.open("rb") as inp,obj.open("wb") as dst:
        subprocess.run([str(compiler)],stdin=inp,stdout=dst,check=True)
    assert obj.stat().st_size>0
    assert not subprocess.check_output(["nm","-u",str(obj)]).strip()
    subprocess.run(["ld","-shared","-z","noexecstack","-o",str(out),str(obj)],check=True)
    a=out.with_suffix(".object.text")
    b=out.with_suffix(".shared.text")
    for f,t in ((obj,a),(out,b)):
        subprocess.run(["objcopy","-O","binary","-j",".text",str(f),str(t)],check=True)
    assert a.read_bytes()==b.read_bytes()
    return {"source":sha(source),"object":sha(obj),"text":sha(a)}


def bind(p):
    fn=ctypes.CDLL(str(p.resolve())).f0
    fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t]*3;fn.restype=ctypes.c_uint32
    return fn
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=sha(compiler)
    assert digest=="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    src=ROOT/'src/vfs_ram_file.hepta';data=src.read_bytes()
    objects={'ram_file':build(compiler,src,out/'ram_file.so')}
    n=campaign(bind(out/'ram_file.so'))
    controls=[
      ('skip-gap',b'compare.lt(b16_i,b16_start)',b'compare.lt(b16_i,b16_i)',Q.pack(1,9,2)+b'AB',state(9,1,4,b'Z'*8)),
      ('wrong-offset',b'int.add.wrap(b20_base,b20_start)',b'int.add.wrap(b20_base,b20_i)',Q.pack(1,9,1)+b'A',state(9,1,4,b'Z'*8)),
      ('stale',b'compare.eq(b6_ex,b6_g)',b'compare.eq(b6_g,b6_g)',Q.pack(1,8,1)+b'A',state(9,1,4,b'Z'*8)),
      ('wrong-generation',b'int.add.wrap(b15_g,b15_one)',b'int.mul.wrap(b15_g,b15_one)',Q.pack(0,9,1),state(9,2,0,b'ZZ')),
      ('wrong-size',b'select(b15_rd,b15_sz,b15_grown)',b'select(b15_rd,b15_sz,b15_sz)',Q.pack(1,9,1)+b'A',state(9,0,4,b'Z'*8)),
      ('wrong-read',b'int.add.wrap(b22_base,b22_start)',b'int.add.wrap(b22_base,b22_i)',Q.pack(0,9,1),state(9,4,2,b'ABCD')),
    ]
    for name,old,new,req,st in controls:
        assert data.count(old)==1
        p=out/(name+'.hepta');p.write_bytes(data.replace(old,new))
        so=out/(name+'.so');objects[name]=build(compiler,p,so)
        try: check(bind(so),req,st)
        except AssertionError: pass
        else: raise AssertionError(name+' escaped oracle')
    report=dict(native_calls=n,negative_controls=len(controls),objects=objects,compiler=digest,actual_payload_copy=True,exclusive_owner_required=True,disjoint_buffers_required=True,live_vfs=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
