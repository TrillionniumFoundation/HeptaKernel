#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native positional reads: independent byte oracle and immutable state guard."""
import ctypes,json,mmap,random,runpy,struct,sys
from pathlib import Path
A=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file_append.py')))
Q,R,MAX,state,build,bind,sha=[A[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(g,n,off):return struct.pack('<QQQQ',7,g,n,off)
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return A['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op!=7:return A['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);cap=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if size>cap or pos>cap or len(q)!=32 or n>4096:return bad(2)
    off=struct.unpack_from('<Q',q,24)[0]
    if off>MAX//2:return bad(8)
    if e!=g:return bad(5)
    data=s[24+off:24+min(size,off+n)] if off<size else b''
    if c<32+len(data):return 1,b'',s
    return 0,R.pack(0,len(data),pos,g)+data,s
def check(fn,q,s,c=4128):
    a=b'X'*3+q+b'X'*8
    src=ctypes.create_string_buffer(a,len(a));dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
    live=ctypes.create_string_buffer(b'X'*7+s+b'X'*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),b'X'*7+after+b'X'*5,a),(got,rc,q.hex(),s[:24].hex(),c)
    return after
def edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,9*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
        base=ctypes.addressof(ctypes.c_char.from_buffer(m))
        for i in (1,4,7):assert prot(base+i*ps,ps,0)==0
        q=req(MAX,4096,0);s=state(MAX,4096,9,bytes(range(256))*16)
        rq,out,live=base+ps-32,base+4*ps-4128,base+7*ps-len(s)
        ctypes.memmove(rq,q,len(q));ctypes.memmove(live,s,len(s))
        assert prot(base,ps,mmap.PROT_READ)==0
        assert prot(base+5*ps,2*ps,mmap.PROT_READ)==0
        rc,reply,after=oracle(q,s,4128)
        for _ in range(2):
            assert fn(rq,len(q),out,4128,live,len(s))==rc
            assert ctypes.string_at(out,4128)==reply and ctypes.string_at(live,len(s))==after==s
            assert ctypes.string_at(rq,len(q))==q
        assert fn(rq,len(q),base+4*ps,0,live,len(s))==1
        assert ctypes.string_at(live,len(s))==s
    return 3
def campaign(fn):
    calls=A['campaign'](fn)
    for g in (0,1,MAX-1,MAX):
      for cap in (0,1,8,64,4096):
       data=(bytes(range(256))*16)[:cap]
       for size in (0,cap//2,cap,cap+1):
        for pos in (0,cap//2,cap,cap+1):
         s=state(g,size,pos,data)
         for off in (0,cap//2,cap,cap+1,MAX//2,MAX//2+1,MAX):
          for n in (0,1,cap,cap+1,4097,MAX):
           for e in (g,(g+1)&MAX):
            for c in (0,31,32,33,4128):
              check(fn,req(e,n,off),s,c);calls+=1
    rng=random.Random(96)
    for _ in range(100):
      s=state(1,0,0,rng.randbytes(128))
      for i in range(100):
        g,sz,pos=Q.unpack_from(s);op=rng.randrange(8)
        n=rng.randrange(-128,129) if 2<=op<=4 else rng.randrange(160)
        q=req(g,n,rng.randrange(180)) if op==7 else Q.pack(op,g,n&MAX)+(rng.randbytes(n) if op in (1,6) else b'')
        s=check(fn,q,s,rng.choice([32,64,4128]));check(fn,q,s);calls+=2
    for ql in range(40):
      check(fn,(req(1,8,0)+b'Z'*8)[:ql],state(1,8,2,b'ABCDEFGH'));calls+=1
    return calls+edges(fn)
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=sha(compiler);assert digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_pread.hepta';data=source.read_bytes()
    objects={'pread':build(compiler,source,out/'pread.so')};calls=campaign(bind(out/'pread.so'))
    s=state(9,5,1,b'ABCDEFGH')
    controls=[
      ('stale','compare.eq(pv_ex,pv_g)','compare.eq(pv_g,pv_g)',req(8,1,2),s),
      ('offset','select(pm_below,pm_off,pm_sz)','select(pm_below,pm_pos,pm_sz)',req(9,2,3),s),
      ('sign','compare.le(po_off,po_max)','compare.le(po_off,po_off)',req(9,1,MAX),s),
      ('count','compare.le(pa_n,pa_max)','compare.le(pa_n,pa_n)',req(9,4097,0),s),
      ('wire','compare.eq(pa_ql,pa_h)','compare.ge(pa_ql,pa_h)',req(9,1,2)+b'Z',s),
      ('cursor','call(pn_r,pn_ok,pn_n,pn_pos,pn_g)','call(pn_r,pn_ok,pn_n,pn_n,pn_g)',req(9,2,3),s),
      ('generation','call(pn_r,pn_ok,pn_n,pn_pos,pn_g)','call(pn_r,pn_ok,pn_n,pn_pos,pn_n)',req(9,2,3),s),
      ('reply-room','compare.ge(pm_len,pm_need)','compare.ge(pm_len,pm_len)',req(9,2,3),s)]
    for name,old,new,q,s in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so');objects[name]=build(compiler,p,so)
      # reply-room mutant gets 33 actual writable bytes, but claims only 33 with 2 bytes due;
      # native buffer trap must terminate a child with SIGILL, not an unrelated signal.
      if name=='reply-room':
        import os,signal
        pid=os.fork()
        if pid==0:
          try:check(bind(so),q,s,33)
          except AssertionError:os._exit(42)
          os._exit(0)
        _,status=os.waitpid(pid,0)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGILL,status
      else:
        try:check(bind(so),q,s)
        except AssertionError:pass
        else:raise AssertionError(name+' escaped')
    report=dict(native_calls=calls,negative_controls=len(controls),objects=objects,compiler=digest,actual_pread=True,unchanged_cursor_generation=True,exclusive_owner_required=True,disjoint_buffers_required=True,live_vfs=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
