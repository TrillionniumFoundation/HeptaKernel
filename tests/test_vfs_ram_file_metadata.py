#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded native RAM file metadata snapshot with immutable source and state."""
import ctypes,json,mmap,os,signal,runpy,struct,sys
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file_pwrite.py')))
Q,R,MAX,state,build,bind,sha=[P[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(g,n=0):return Q.pack(9,g,n)
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return P['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op!=9:return P['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);cap=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if size>cap or pos>cap or len(q)!=24 or n!=0:return bad(2)
    if e!=g:return bad(5)
    if c<40:return 1,b'',s
    return 0,struct.pack('<QQQQQ',0,size,pos,g,cap),s
def check(fn,q,s,c=48):
    a=b'X'*3+q+b'X'*8
    src=ctypes.create_string_buffer(a,len(a));dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
    live=ctypes.create_string_buffer(b'X'*7+s+b'X'*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),b'X'*7+after+b'X'*5,a),(got,rc,q[:24].hex(),s[:24].hex(),c)
    return after
def edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,8*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
        base=ctypes.addressof(ctypes.c_char.from_buffer(m))
        for i in (1,4,7):assert prot(base+i*ps,ps,0)==0
        q=req(MAX);s=state(MAX,4095,4096,bytes(range(256))*16)
        rq,out,live=base+ps-24,base+4*ps-40,base+7*ps-len(s)
        ctypes.memmove(rq,q,len(q));ctypes.memmove(live,s,len(s))
        assert prot(base,ps,mmap.PROT_READ)==0
        assert prot(base+5*ps,2*ps,mmap.PROT_READ)==0
        rc,rep,after=oracle(q,s,40)
        for _ in range(2):
            assert fn(rq,len(q),out,40,live,len(s))==rc==0
            assert ctypes.string_at(out,40)==rep and ctypes.string_at(live,len(s))==after==s
            assert ctypes.string_at(rq,len(q))==q
        ctypes.memset(out,0xa5,40)
        assert fn(rq,len(q),out+1,39,live,len(s))==1
        assert ctypes.string_at(out,40)==b'\xa5'*40 and ctypes.string_at(live,len(s))==s
    return 3
def campaign(fn):
    inherited=P['campaign'](fn);calls=0
    for g in (0,1,MAX-1,MAX):
      for cap in (0,1,8,64,4096):
       for size in (0,cap//2,cap,cap+1):
        for pos in (0,cap//2,cap,cap+1):
         s=state(g,size,pos,b'Z'*cap)
         for e in (g,(g+1)&MAX):
          for n in (0,1,MAX):
           for extra in (b'',b'Z'):
            for c in (0,31,32,39,40,41,4128):
              assert check(fn,req(e,n)+extra,s,c)==s;calls+=1
    for qlen in range(33):
      for slen in (0,23,24,25,4120,4121):
        s=(state(1,0,0,b'Z'*4096)+b'Z')[:slen]
        check(fn,(req(1)+b'Z'*9)[:qlen],s);calls+=1
    # Observe metadata between actual positional writes; stale expected generation
    # cannot return the new snapshot and a successful observation never consumes it.
    s=state(3,0,5,b'Z'*64)
    for i in range(64):
      g,size,pos=Q.unpack_from(s)
      assert check(fn,req(g),s)==s;calls+=1
      s=check(fn,P['req'](g,1,i,bytes([i])),s);calls+=1
      assert check(fn,req(g),s)==s;calls+=1
      assert check(fn,req(g+1),s)==s;calls+=1
    return inherited,calls+edges(fn)
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=sha(compiler);assert digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_metadata.hepta';data=source.read_bytes()
    objects={'metadata':build(compiler,source,out/'metadata.so')}
    inherited,calls=campaign(bind(out/'metadata.so'))
    s=state(9,5,1,b'ABCDEFGH')
    controls=[
      ('stale','compare.eq(mv_ex,mv_g)','compare.eq(mv_g,mv_g)',req(8),s,48),
      ('reserved','compare.eq(mw_n,mw_zero)','compare.eq(mw_n,mw_n)',req(9,1),s,48),
      ('wire','compare.eq(mw_ql,mw_header)','compare.ge(mw_ql,mw_header)',req(9)+b'Z',s,48),
      ('size','call(me_r,me_code,me_sz,me_pos,me_g)','call(me_r,me_code,me_cap,me_pos,me_g)',req(9),s,48),
      ('cursor','call(me_r,me_code,me_sz,me_pos,me_g)','call(me_r,me_code,me_sz,me_sz,me_g)',req(9),s,48),
      ('generation','call(me_r,me_code,me_sz,me_pos,me_g)','call(me_r,me_code,me_sz,me_pos,me_sz)',req(9),s,48),
      ('capacity','call(me_r,me_off,me_cap)','call(me_r,me_off,me_sz)',req(9),s,48),
      ('reply-room','compare.ge(mr_len,mr_need)','compare.ge(mr_len,mr_len)',req(9),s,39)]
    for name,old,new,q,s,c in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so');objects[name]=build(compiler,p,so)
      if name=='reply-room':
        pid=os.fork()
        if pid==0:
          try:check(bind(so),q,s,c)
          except AssertionError:os._exit(42)
          os._exit(0)
        _,status=os.waitpid(pid,0)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGILL,status
      else:
        try:check(bind(so),q,s,c)
        except AssertionError:pass
        else:raise AssertionError(name+' escaped')
    report=dict(inherited_native_calls=inherited,new_native_calls=calls,native_calls=inherited+calls,negative_controls=len(controls),objects=objects,compiler=digest,actual_metadata_snapshot=True,unchanged_state=True,exclusive_owner_required=True,disjoint_buffers_required=True,live_vfs=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
