#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Byte-exact native truncate, seek and payload lifecycle."""
import ctypes,json,mmap,random,runpy,sys
from pathlib import Path
S=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file_seek.py')))
Q,R,MAX,state,build,bind,sha=[S[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(op,g,n):return Q.pack(op,g,n&MAX)
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return S['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op!=5:return S['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);capacity=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if size>capacity or pos>capacity or len(q)!=24:return bad(2)
    if e!=g:return bad(5)
    if n>capacity:return bad(8)
    if n==size:return 0,R.pack(0,0,pos,g),s
    if g==MAX:return bad(6)
    data=bytearray(s[24:])
    lo,hi=sorted((n,size));data[lo:hi]=bytes(hi-lo)
    return 0,R.pack(0,0,pos,g+1),state(g+1,n,pos,bytes(data))
def check(fn,q,s,c=4128):
    a=b'X'*3+q+b'X'*8
    src=ctypes.create_string_buffer(a,len(a));dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
    live=ctypes.create_string_buffer(b'X'*7+s+b'X'*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),b'X'*7+after+b'X'*5,a),(got,rc,q[:24].hex(),s[:24].hex(),c)
    return after
def guard_edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,7*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
        base=ctypes.addressof(ctypes.c_char.from_buffer(m))
        for i in (1,3,6):assert prot(base+i*ps,ps,0)==0
        q=req(5,9,4096);s=state(9,1,4096,b'Z'*4096)
        rq,out,live=base+ps-24,base+3*ps-32,base+6*ps-len(s)
        ctypes.memmove(rq,q,len(q));ctypes.memmove(live,s,len(s))
        assert prot(base,ps,mmap.PROT_READ)==0
        rc,reply,after=oracle(q,s,32)
        assert fn(rq,len(q),out,32,live,len(s))==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,len(s))==after
        # Reinitialize only the read-only request region, not the backing object.
        assert prot(base,ps,mmap.PROT_READ|mmap.PROT_WRITE)==0
        q=req(5,10,0);ctypes.memmove(rq,q,len(q));assert prot(base,ps,mmap.PROT_READ)==0
        rc,reply,after2=oracle(q,after,32)
        assert fn(rq,len(q),out,32,live,len(s))==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,len(s))==after2
        assert after2[24:]==bytes(4096)
        assert fn(base+ps,0,base+3*ps,0,base+6*ps,0)==1
        assert fn(base+ps,0,out,32,base+6*ps,0)==2
    return 4
def campaign(fn):
    calls=0
    for g in (0,1,MAX-1,MAX):
      for cap in (0,1,8,64,4096):
       for sz in (0,cap//2,cap,cap+1):
        for pos in (0,cap//2,cap,cap+1):
         s=state(g,sz,pos,b'Z'*cap)
         for op in (5,6):
          for n in (0,1,cap//2,cap,cap+1,4097,MAX):
           for ex in (g,(g+1)&MAX):
            for c in (0,31,32,4128):
             check(fn,req(op,ex,n),s,c);calls+=1
    for ql in range(33):
      for sl in (0,23,24,25,4120,4121):
       check(fn,(req(5,1,0)+b'Z'*9)[:ql],(state(1,0,0,b'Z'*4096)+b'Z')[:sl]);calls+=1
    rng=random.Random(94)
    for _ in range(100):
     s=state(1,0,0,rng.randbytes(128))
     for i in range(100):
      g,sz,pos=Q.unpack_from(s);op=rng.randrange(6)
      n=rng.randrange(-128,129) if 2<=op<=4 else rng.randrange(160)
      q=req(op,g,n)+(rng.randbytes(n) if op==1 else b'')
      s=check(fn,q,s,rng.choice([32,64,4128]));check(fn,q,s);calls+=2
    s=state(9,6,5,b'ABCDEFxy')
    for op,n,p in ((5,2,b''),(5,6,b''),(2,0,b''),(0,6,b''),(5,1,b''),(1,1,b'Q')):
      g,_,_=Q.unpack_from(s);s=check(fn,req(op,g,n)+p,s);calls+=1
    assert s[24:]==b'A'+bytes(5)+b'Qy'
    assert Q.unpack_from(s)==(15,7,7)
    return calls+guard_edges(fn)+S['P']['edges'](fn)
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=sha(compiler);assert digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_truncate.hepta';data=source.read_bytes()
    objects={'truncate':build(compiler,source,out/'truncate.so')};calls=campaign(bind(out/'truncate.so'))
    s=state(9,3,2,b'ABCDEFGH')
    controls=[
      ('stale','compare.eq(tv_ex,tv_g)','compare.eq(tv_g,tv_g)',req(5,8,1),s),
      ('range','compare.le(tc_n,tc_cap)','compare.lt(tc_n,tc_cap)',req(5,9,8),s),
      ('noop','compare.eq(th_n,th_sz)','compare.eq(th_sz,th_sz)',req(5,9,1),s),
      ('gen','int.add.wrap(tp_g,tp_one)','int.mul.wrap(tp_g,tp_one)',req(5,9,1),s),
      ('overflow','compare.lt(tg_g,tg_max)','compare.le(tg_g,tg_max)',req(5,MAX,1),state(MAX,3,2,b'ABCDEFGH')),
      ('zero','compare.lt(tl_i,tl_end)','compare.lt(tl_i,tl_i)',req(5,9,1),s),
      ('extend-zero','select(tp_shrink,tp_n,tp_sz)','select(tp_shrink,tp_n,tp_n)',req(5,9,7),s),
      ('offset','commit(tk_r,tk_s,tk_g,tk_n,tk_pos,tk_zero)','commit(tk_r,tk_s,tk_g,tk_n,tk_n,tk_zero)',req(5,9,1),s)]
    for name,old,new,q,s in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so')
      objects[name]=build(compiler,p,so)
      try:check(bind(so),q,s)
      except AssertionError:pass
      else:raise AssertionError(name+' escaped')
    report=dict(native_calls=calls,negative_controls=len(controls),objects=objects,compiler=digest,actual_payload_copy=True,actual_bounded_seek=True,actual_truncate=True,exclusive_owner_required=True,disjoint_buffers_required=True,live_vfs=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
