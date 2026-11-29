#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native bounded positional write, byte oracle, independently compiled mutants."""
import ctypes,json,mmap,random,runpy,struct,sys
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file_pread.py')))
Q,R,MAX,state,build,bind,sha=[P[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(g,n,off,data=b''):return struct.pack('<QQQQ',8,g,n,off)+data
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return P['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op!=8:return P['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);cap=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if size>cap or pos>cap or n>4096 or len(q)!=32+n:return bad(2)
    off=struct.unpack_from('<Q',q,24)[0]
    if off>MAX//2:return bad(8)
    if e!=g:return bad(5)
    if not n:return 0,R.pack(0,0,pos,g),s
    if off>=cap:return bad(7)
    if g==MAX:return bad(6)
    amount=min(n,cap-off);end=off+amount
    data=bytearray(s[24:])
    if off>size:data[size:off]=bytes(off-size)
    data[off:end]=q[32:32+amount]
    return 0,R.pack(0,amount,pos,g+1),state(g+1,max(size,end),pos,bytes(data))
def check(fn,q,s,c=4128):
    a=b'X'*3+q+b'X'*8
    src=ctypes.create_string_buffer(a,len(a));dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
    live=ctypes.create_string_buffer(b'X'*7+s+b'X'*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),b'X'*7+after+b'X'*5,a),(got,rc,q[:32].hex(),s[:24].hex(),c)
    return after
def edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,9*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
        base=ctypes.addressof(ctypes.c_char.from_buffer(m))
        for i in (2,4,7):assert prot(base+i*ps,ps,0)==0
        q=req(9,4096,1,bytes(range(256))*16);s=state(9,0,11,b'Z'*4096)
        rq,out,live=base+2*ps-len(q),base+4*ps-32,base+7*ps-len(s)
        ctypes.memmove(rq,q,len(q));ctypes.memmove(live,s,len(s))
        assert prot(base,2*ps,mmap.PROT_READ)==0
        rc,rep,after=oracle(q,s,32)
        assert fn(rq,len(q),out,32,live,len(s))==rc
        assert ctypes.string_at(out,32)==rep and ctypes.string_at(live,len(s))==after
        assert ctypes.string_at(rq,len(q))==q
        rc,rep,after2=oracle(q,after,32)
        assert fn(rq,len(q),out,32,live,len(s))==rc==5
        assert ctypes.string_at(out,32)==rep and ctypes.string_at(live,len(s))==after2==after
        assert fn(rq,len(q),base+4*ps,0,live,len(s))==1
        assert ctypes.string_at(live,len(s))==after
    return 3
def campaign(fn):
    calls=P['campaign'](fn)
    for g in (0,1,MAX-1,MAX):
      for cap in (0,1,8,64,4096):
       for size in (0,cap//2,cap,cap+1):
        for pos in (0,cap//2,cap,cap+1):
         s=state(g,size,pos,b'Z'*cap)
         for off in (0,cap//2,cap,cap+1,MAX//2,MAX//2+1,MAX):
          for n in (0,1,cap,cap+1,4097,MAX):
           for e in (g,(g+1)&MAX):
            for c in (0,31,32,4128):
              q=req(e,n,off,b'Q'*min(n,4097))
              check(fn,q,s,c);calls+=1
    rng=random.Random(97)
    for _ in range(100):
      s=state(1,0,0,rng.randbytes(128))
      for i in range(100):
        g,sz,pos=Q.unpack_from(s);op=rng.randrange(9)
        n=rng.randrange(-128,129) if 2<=op<=4 else rng.randrange(160)
        q=req(g,n,rng.randrange(180),rng.randbytes(n)) if op==8 else (P['req'](g,n,rng.randrange(180)) if op==7 else Q.pack(op,g,n&MAX)+(rng.randbytes(n) if op in (1,6) else b''))
        s=check(fn,q,s,rng.choice([31,32,64,4128]));check(fn,q,s);calls+=2
    for ql in range(42):
      check(fn,(req(1,8,0,b'Q'*8)+b'Z'*8)[:ql],state(1,8,2,b'ABCDEFGH'));calls+=1
    return calls+edges(fn)
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=sha(compiler);assert digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_pwrite.hepta';data=source.read_bytes()
    objects={'pwrite':build(compiler,source,out/'pwrite.so')};calls=campaign(bind(out/'pwrite.so'))
    s=state(9,3,1,b'ABCDEFGH')
    controls=[
      ('stale','compare.eq(py_ex,py_g)','compare.eq(py_g,py_g)',req(8,1,2,b'Q'),s),
      ('offset','int.add.wrap(pk_off,pk_i)','int.add.wrap(pk_pos,pk_i)',req(9,2,3,b'XY'),s),
      ('sign','compare.le(px_off,px_max)','compare.le(px_off,px_off)',req(9,0,MAX),s),
      ('wire','compare.eq(pw_ql,pw_need)','compare.ge(pw_ql,pw_need)',req(9,1,2,b'QZ'),s),
      ('gap','compare.lt(pg_i,pg_off)','compare.lt(pg_off,pg_off)',req(9,1,5,b'Q'),s),
      ('cursor','commit(pj_r,pj_s,pj_g,pj_sz,pj_pos,pj_n)','commit(pj_r,pj_s,pj_g,pj_sz,pj_off,pj_n)',req(9,1,4,b'Q'),s),
      ('generation','int.add.wrap(pp_g,pp_one)','int.add.wrap(pp_g,pp_g)',req(9,1,4,b'Q'),s),
      ('overflow','compare.lt(pu_g,pu_max)','compare.le(pu_g,pu_max)',req(MAX,1,1,b'Q'),state(MAX,3,1,b'ABCDEFGH'))]
    for name,old,new,q,s in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so');objects[name]=build(compiler,p,so)
      try:check(bind(so),q,s)
      except AssertionError:pass
      else:raise AssertionError(name+' escaped')
    report=dict(native_calls=calls,negative_controls=len(controls),objects=objects,compiler=digest,actual_pwrite=True,unchanged_cursor=True,exclusive_owner_required=True,disjoint_buffers_required=True,live_vfs=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

