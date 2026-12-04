#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded zero range with extension; independently compare real Linux fallocate."""
import ctypes, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file_zero.py')))
Q,R,MAX,state,build,bind,sha=[P[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(g,n,off):return Q.pack(11,g,n)+struct.pack('<Q',off)
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return P['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op!=11:return P['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);cap=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if size>cap or pos>cap or len(q)!=32 or not 1<=n<=4096:return bad(2)
    off=struct.unpack_from('<Q',q,24)[0]
    if off>MAX//2:return bad(8)
    if e!=g:return bad(5)
    if off>cap or n>cap-off:return bad(7)
    if g==MAX:return bad(6)
    data=bytearray(s[24:]);start=min(off,size);end=off+n
    data[start:end]=bytes(end-start)
    return 0,R.pack(0,n,pos,g+1),state(g+1,max(size,end),pos,bytes(data))
def check(fn,q,s,c=48):
    a=b'X'*3+q+b'X'*8
    src=ctypes.create_string_buffer(a,len(a));dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
    live=ctypes.create_string_buffer(b'X'*7+s+b'X'*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),b'X'*7+after+b'X'*5,a),(got,rc,q.hex(),s[:24].hex(),c)
    return after
def campaign(fn):
    inherited=sum(P['campaign'](fn));calls=0
    for g in (0,1,MAX-1,MAX):
      for cap in (0,1,8,64,4096):
       for size in (0,cap//2,cap,cap+1):
        for pos in (0,cap,cap+1):
         s=state(g,size,pos,bytes((i%251)+1 for i in range(cap)))
         for e in (g,(g+1)&MAX):
          for n in (0,1,8,4096,4097,MAX):
           for off in (0,size//2,size,size+1,cap,cap+1,MAX//2,MAX//2+1):
            for c in (31,32,48):
              check(fn,req(e,n,off),s,c);calls+=1
    for n in range(41):
      check(fn,(req(1,1,0)+b'X'*9)[:n],state(1,4,2,b'ABCD'));calls+=1
    return inherited,calls
def linux(fn):
    libc=ctypes.CDLL(None,use_errno=True)
    fall=libc.fallocate
    fall.argtypes=[ctypes.c_int,ctypes.c_int,ctypes.c_longlong,ctypes.c_longlong]
    fall.restype=ctypes.c_int
    rng=random.Random(0x102);counts={'inside':0,'cross':0,'beyond':0,'at_eof':0};calls=0
    with tempfile.TemporaryDirectory() as td:
      fd=os.open(Path(td)/'oracle',os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
      try:
       for i in range(1024):
        cap=4096
        size=rng.randrange(cap+1);pos=rng.randrange(cap+1)
        off=rng.randrange(cap);n=rng.randrange(1,cap-off+1)
        if i<4:size,pos,off,n=((64,7,4,3),(64,9,62,8),(4,2,100,9),(4,3,4,1))[i]
        data=rng.randbytes(size);back=data+b'Z'*(cap-size)
        os.ftruncate(fd,0);assert os.pwrite(fd,data,0)==size
        os.lseek(fd,pos,os.SEEK_SET)
        s=state(i+1,size,pos,back);q=req(i+1,n,off)
        assert fall(fd,16,off,n)==0,ctypes.get_errno() # FALLOC_FL_ZERO_RANGE, no KEEP_SIZE or fallback
        after=check(fn,q,s);calls+=1
        g,sz,p=Q.unpack_from(after)
        assert (g,sz,p)==(i+2,os.fstat(fd).st_size,os.lseek(fd,0,os.SEEK_CUR))
        assert after[24:24+sz]==os.pread(fd,cap,0)
        assert check(fn,q,after)==after;calls+=1
        k='beyond' if off>size else 'at_eof' if off==size else 'cross' if off+n>size else 'inside'
        counts[k]+=1
       assert all(counts.values())
       ctypes.set_errno(0);assert fall(fd,16,0,0)==-1 and ctypes.get_errno()==22
      finally:os.close(fd)
    return calls,counts
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(compiler)=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_zero_grow.hepta';data=source.read_bytes()
    objects={'grow':build(compiler,source,out/'grow.so')}
    fn=bind(out/'grow.so');inherited,calls=campaign(fn);lc,counts=linux(fn)
    s=state(9,5,1,b'ABCDEFGHIJKLMNOP')
    controls=[
      ('wire','compare.eq(gw_ql,gw_h)','compare.ge(gw_ql,gw_h)',req(9,1,0)+b'X',s),
      ('empty','compare.gt(gw_n,gw_zero)','compare.ge(gw_n,gw_zero)',req(9,0,0),s),
      ('sign','compare.le(go_off,go_max)','compare.le(go_off,go_off)',req(9,1,MAX),s),
      ('stale','compare.eq(gv_ex,gv_g)','compare.eq(gv_g,gv_g)',req(8,1,0),s),
      ('range','compare.le(gr_n,gr_left)','compare.le(gr_n,gr_n)',req(9,2,15),s),
      ('gap','select(gp_gap,gp_sz,gp_off)','select(gp_gap,gp_off,gp_off)',req(9,1,10),s),
      ('size','select(gp_ext,gp_end,gp_sz)','select(gp_ext,gp_sz,gp_sz)',req(9,1,10),s),
      ('byte','gx_zero:u8 = const() {"value":0}','gx_zero:u8 = const() {"value":1}',req(9,1,2),s),
      ('generation','int.add.wrap(gp_g,gp_one)','int.sub.wrap(gp_g,gp_one)',req(9,1,2),s),
      ('cursor','commit(gl_r,gl_s,gl_g,gl_sz,gl_pos,gl_n)','commit(gl_r,gl_s,gl_g,gl_sz,gl_end,gl_n)',req(9,1,2),s),
      ('exhausted','compare.lt(gg_g,gg_max)','compare.le(gg_g,gg_max)',req(MAX,1,0),state(MAX,5,1,b'ABCDEFGHIJKLMNOP'))]
    # The unsafe range mutant can trap at the buffer boundary. Run it in a child.
    import subprocess
    for name,old,new,q,st in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so');objects[name]=build(compiler,p,so)
      if name=='range':
        result=subprocess.run([sys.executable,'-I','-S','-B',__file__,'mutant',str(so),q.hex(),st.hex()],capture_output=True)
        assert result.returncode in (-4,-6,-11) or (result.returncode==1 and b'AssertionError' in result.stderr), (name,result.returncode,result.stderr)
      else:
        try:check(bind(so),q,st)
        except AssertionError:pass
        else:raise AssertionError('missed mutation '+name)
      print('detected',name,flush=True)
    report={'compiler':sha(compiler),'objects':objects,'inherited':inherited,'new':calls,'linux_native_calls':lc,'linux_cases':counts,'mutations':len(controls),'full_linux_acceptance':'HOLD'}
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':
    if sys.argv[1]=='mutant':
      check(bind(Path(sys.argv[2])),bytes.fromhex(sys.argv[3]),bytes.fromhex(sys.argv[4]))
    else:main()
