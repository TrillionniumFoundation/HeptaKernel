#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-file bounded nonoverlapping positional copy; independent Linux oracle."""
import ctypes, errno, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file_zero_grow.py')))
Q,R,MAX,state,build,bind,sha=[P[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(g,n,src,dst):return Q.pack(12,g,n)+struct.pack('<QQ',src,dst)
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return P['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op!=12:return P['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);cap=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if len(q)!=40 or n>4096 or size>cap or pos>cap:return bad(2)
    src,dst=struct.unpack_from('<QQ',q,24)
    if max(src,dst)>MAX//2:return bad(8)
    if e!=g:return bad(5)
    m=min(n,max(size-src,0))
    if not m:return 0,R.pack(0,0,pos,g),s
    if dst>=cap:return bad(7)
    m=min(m,cap-dst)
    if max(src,dst)<min(src+m,dst+m):return bad(2)
    if g==MAX:return bad(6)
    data=bytearray(s[24:])
    if dst>size:data[size:dst]=bytes(dst-size)
    data[dst:dst+m]=s[24+src:24+src+m]
    return 0,R.pack(0,m,pos,g+1),state(g+1,max(size,dst+m),pos,bytes(data))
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
           for src in (0,size//2,size,cap,MAX//2+1):
            for dst in (0,size//2,size,cap,MAX//2+1):
             for c in (31,32,48):
              check(fn,req(e,n,src,dst),s,c);calls+=1
    for n in range(49):
      check(fn,(req(1,1,0,2)+b'X'*8)[:n],state(1,4,2,b'ABCD'));calls+=1
    return inherited,calls
def linux(fn):
    rng=random.Random(104);cases={'inside':0,'extend':0,'gap':0,'short_eof':0,'short_capacity':0,'overlap':0,'eof':0};calls=0
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as td:
      fd=os.open(Path(td)/'oracle',os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
      try:
       for i in range(1024):
        cap=4096
        # Distinct halves, random positive lengths. Requested ranges never overlap.
        if i%2:src=rng.randrange(0,1024);dst=rng.randrange(2048,3072)
        else:src=rng.randrange(2048,3072);dst=rng.randrange(0,1024)
        size=rng.randrange(src+1,cap+1);n=rng.randrange(1,1025);pos=rng.randrange(cap+1)
        if i<7:size,pos,src,dst,n=((64,7,0,32,4),(64,9,0,64,8),(4,2,0,100,4),(4,3,0,100,8),(4096,3,0,4094,8),(64,3,0,2,4),(64,3,64,128,4))[i]
        data=rng.randbytes(size);back=data+b'Z'*(cap-size)
        os.ftruncate(fd,0);assert os.pwrite(fd,data,0)==size
        os.lseek(fd,pos,os.SEEK_SET)
        s=state(i+1,size,pos,back);q=req(i+1,n,src,dst)
        if i==5:
          try:os.copy_file_range(fd,fd,n,src,dst)
          except OSError as exc:assert exc.errno==errno.EINVAL,exc
          else:raise AssertionError('overlap accepted by Linux')
          assert check(fn,q,s)==s;calls+=1;cases['overlap']+=1
          continue
        m=os.copy_file_range(fd,fd,min(n,cap-dst),src,dst)
        after=check(fn,q,s);calls+=1
        g,sz,p=Q.unpack_from(after)
        assert m==min(n,max(0,size-src),cap-dst)
        assert (g,sz,p)==(i+1+bool(m),os.fstat(fd).st_size,os.lseek(fd,0,os.SEEK_CUR))
        assert after[24:24+sz]==os.pread(fd,cap,0)
        if m:assert check(fn,q,after)==after;calls+=1
        k='eof' if not m else 'short_capacity' if m<n and cap-dst==m else 'short_eof' if m<n else 'gap' if dst>size else 'extend' if dst+m>size else 'inside'
        cases[k]+=1
       assert all(cases.values()),cases
      finally:os.close(fd)
    return calls,cases
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(compiler)=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_copy.hepta';data=source.read_bytes()
    objects={'copy':build(compiler,source,out/'copy.so')};fn=bind(out/'copy.so')
    inherited,calls=campaign(fn);lc,cases=linux(fn)
    mixed=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_posix_mixed_grow.py')))
    mixed_calls,mixed_ops,_=mixed['exercise'](fn,0xD000,1000,True)
    s=state(9,5,1,b'ABCDEFGHIJKLMNOP')
    controls=[
      ('wire','compare.eq(cw_ql,cw_h)','compare.ge(cw_ql,cw_h)',req(9,1,0,10)+b'X',s),
      ('stale','compare.eq(cv_ex,cv_g)','compare.eq(cv_g,cv_g)',req(8,1,0,10),s),
      ('overlap','bool.or(cr_a,cr_b)','bool.or(cr_a,cr_a)',req(9,1,2,0),s),
      ('gap','compare.lt(ca_i,ca_dst)','compare.lt(ca_i,ca_i)',req(9,1,0,10),s),
      ('size','select(cb_ext,cb_end,cb_sz)','select(cb_ext,cb_sz,cb_sz)',req(9,1,0,10),s),
      ('byte','int.add.wrap(cx_src,cx_base)','int.add.wrap(cx_dst,cx_base)',req(9,1,0,10),s),
      ('generation','int.add.wrap(cb_g,cb_one)','int.sub.wrap(cb_g,cb_one)',req(9,1,0,10),s),
      ('cursor','commit(cl_r,cl_s,cl_g,cl_sz,cl_pos,cl_n)','commit(cl_r,cl_s,cl_g,cl_sz,cl_dst,cl_n)',req(9,1,0,10),s),
      ('exhausted','compare.lt(cg_g,cg_max)','compare.le(cg_g,cg_max)',req(MAX,1,0,10),state(MAX,5,1,b'ABCDEFGHIJKLMNOP'))]
    for name,old,new,q,st in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so');objects[name]=build(compiler,p,so)
      try:check(bind(so),q,st)
      except AssertionError:pass
      else:raise AssertionError('missed mutation '+name)
      print('detected',name,flush=True)
    report={'compiler':sha(compiler),'objects':objects,'inherited':inherited,'new':calls,'linux_native_calls':lc,'linux_cases':cases,'mixed_native_calls':mixed_calls,'mixed_operations':sum(mixed_ops),'mutations':len(controls),'full_linux_acceptance':'HOLD'}
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
