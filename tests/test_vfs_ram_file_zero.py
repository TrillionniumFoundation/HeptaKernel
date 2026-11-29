#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native bounded keep-size zero range, not a Linux fallocate implementation."""
import ctypes, json, mmap, runpy, struct, sys
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file_metadata.py')))
Q,R,MAX,state,build,bind,sha=[P[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(g,n,off):return Q.pack(10,g,n)+struct.pack('<Q',off)
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return P['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op!=10:return P['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);cap=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if size>cap or pos>cap or len(q)!=32 or n>4096:return bad(2)
    off=struct.unpack_from('<Q',q,24)[0]
    if off>MAX//2:return bad(8)
    if e!=g:return bad(5)
    count=min(n,max(0,size-off))
    if not count:return 0,R.pack(0,0,pos,g),s
    if g==MAX:return bad(6)
    payload=bytearray(s[24:]);payload[off:off+count]=bytes(count)
    return 0,R.pack(0,count,pos,g+1),state(g+1,size,pos,bytes(payload))
def check(fn,q,s,c=48):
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
    with mmap.mmap(-1,8*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
      base=ctypes.addressof(ctypes.c_char.from_buffer(m))
      for i in (1,4,7):assert prot(base+i*ps,ps,0)==0
      s=state(9,4096,17,b'Z'*4096)
      rq,out,live=base+ps-32,base+4*ps-32,base+7*ps-len(s)
      q=req(9,4096,4095)
      ctypes.memmove(rq,q,32);ctypes.memmove(live,s,len(s))
      assert prot(base,ps,mmap.PROT_READ)==0
      rc,rep,after=oracle(q,s,32)
      assert fn(rq,32,out,32,live,len(s))==rc==0
      assert ctypes.string_at(out,32)==rep and ctypes.string_at(live,len(s))==after
      assert ctypes.string_at(rq,32)==q
      assert prot(base,ps,mmap.PROT_READ|mmap.PROT_WRITE)==0
      q=req(10,4096,4096);ctypes.memmove(rq,q,32)
      assert prot(base,ps,mmap.PROT_READ)==0
      assert prot(base+5*ps,2*ps,mmap.PROT_READ)==0
      rc,rep,unchanged=oracle(q,after,32)
      assert fn(rq,32,out,32,live,len(s))==rc==0
      assert ctypes.string_at(out,32)==rep and ctypes.string_at(live,len(s))==unchanged==after
      assert ctypes.string_at(rq,32)==q
    return 2
def campaign(fn):
    old=P['campaign'](fn); inherited=sum(old);calls=0
    for g in (0,1,MAX-1,MAX):
      for cap in (0,1,8,64,4096):
       for size in (0,cap//2,cap,cap+1):
        for pos in (0,cap,cap+1):
         s=state(g,size,pos,bytes((i%251)+1 for i in range(cap)))
         for e in (g,(g+1)&MAX):
          for n in (0,1,8,4096,4097,MAX):
           for off in (0,size//2,size,size+1,MAX//2,MAX//2+1):
            for c in (31,32,48):
              check(fn,req(e,n,off),s,c);calls+=1
    s=state(1,64,7,bytes(range(1,65)))
    for i in range(64):
      g,size,pos=Q.unpack_from(s)
      q=req(g,2,i)
      s=check(fn,q,s);calls+=1
      assert check(fn,q,s)==s;calls+=1
      check(fn,P['req'](g+1),s);calls+=1
    for n in range(41):
      check(fn,(req(1,1,0)+b'X'*9)[:n],state(1,4,2,b'ABCD'));calls+=1
    return inherited,calls+edges(fn)
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=sha(compiler);assert digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_zero.hepta';data=source.read_bytes()
    objects={'zero':build(compiler,source,out/'zero.so')}
    inherited,calls=campaign(bind(out/'zero.so'))
    s=state(9,5,1,b'ABCDEFGH')
    controls=[
      ('stale','compare.eq(zv_ex,zv_g)','compare.eq(zv_g,zv_g)',req(8,1,0),s),
      ('wire','compare.eq(zw_ql,zw_h)','compare.ge(zw_ql,zw_h)',req(9,1,0)+b'X',s),
      ('sign','compare.le(zo_off,zo_max)','compare.le(zo_off,zo_off)',req(9,1,MAX),s),
      ('clamp','select(za_fit,za_n,za_left)','select(za_fit,za_n,za_n)',req(9,3,4),s),
      ('byte','zb_zero:u8 = const() {"value":0}','zb_zero:u8 = const() {"value":1}',req(9,1,2),s),
      ('offset','int.add.wrap(zb_base,zb_i)','int.add.wrap(zb_i,zb_i)',req(9,1,2),s),
      ('generation','int.add.wrap(zp_g,zp_one)','int.sub.wrap(zp_g,zp_one)',req(9,1,2),s),
      ('cursor','commit(zl_r,zl_s,zl_g,zl_sz,zl_pos,zl_n)','commit(zl_r,zl_s,zl_g,zl_sz,zl_base,zl_n)',req(9,1,2),s),
      ('exhausted','compare.lt(zg_g,zg_max)','compare.le(zg_g,zg_max)',req(MAX,1,0),state(MAX,5,1,b'ABCDEFGH'))]
    for name,old,new,q,s in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so');objects[name]=build(compiler,p,so)
      try:check(bind(so),q,s)
      except AssertionError:pass
      else:raise AssertionError(name+' escaped')
    report=dict(inherited_native_calls=inherited,new_native_calls=calls,native_calls=inherited+calls,negative_controls=len(controls),objects=objects,compiler=digest,actual_range_zero=True,keep_size=True,immutable_cursor=True,exclusive_owner_required=True,disjoint_buffers_required=True,live_vfs=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
