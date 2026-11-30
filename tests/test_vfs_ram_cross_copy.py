#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded two-slot cross-file positional copy; no guest VFS claims."""
import ctypes, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file.py')))
Q,R,MAX,state,build,bind,sha=[P[k] for k in ('Q','R','MAX','state','build','bind','sha')]
W=struct.Struct('<6Q')
CAP=4096
STRIDE=CAP+24
def req(d,sg,dg,n,src,dst):return W.pack(d,sg,dg,n,src,dst)
def oracle(q,s,c):
    if c<32:return 1,b'',s
    def bad(k):return k,R.pack(k,0,0,0),s
    if len(q)!=48 or len(s)!=2*STRIDE:return bad(2)
    d,es,ed,n,x,y=W.unpack(q)
    if d>1 or n>CAP:return bad(2)
    if max(x,y)>MAX//2:return bad(8)
    a,b=d*STRIDE,(1-d)*STRIDE
    sg,ss,sp=Q.unpack_from(s,a);dg,ds,dp=Q.unpack_from(s,b)
    if max(ss,sp,ds,dp)>CAP:return bad(2)
    if (es,ed)!=(sg,dg):return bad(5)
    m=min(n,max(ss-x,0))
    if not m:return 0,R.pack(0,0,dp,dg),s
    if y>=CAP:return bad(7)
    if dg==MAX:return bad(6)
    m=min(m,CAP-y)
    t=bytearray(s)
    if y>ds:t[b+24+ds:b+24+y]=bytes(y-ds)
    t[b+24+y:b+24+y+m]=s[a+24+x:a+24+x+m]
    Q.pack_into(t,b,dg+1,max(ds,y+m),dp)
    return 0,R.pack(0,m,dp,dg+1),bytes(t)
def check(fn,q,s,c=48):
    a=b'X'*3+q+b'X'*8
    src=ctypes.create_string_buffer(a,len(a));dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
    live=ctypes.create_string_buffer(b'X'*7+s+b'X'*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),b'X'*7+after+b'X'*5,a),(got,rc,q.hex(),c)
    return after
def pair(g0=9,g1=11,s0=100,s1=50,p0=7,p1=9):
    return state(g0,s0,p0,bytes((i%251)+1 for i in range(CAP)))+state(g1,s1,p1,b'Z'*CAP)
def campaign(fn):
    count=0
    for d in (0,1,2):
      for sg,dg in ((9,11),(11,9),(8,11),(9,10),(MAX,MAX)):
       for n in (0,1,64,4096,4097,MAX):
        for x in (0,49,50,100,4096,MAX//2+1):
         for y in (0,49,50,100,4095,4096,MAX//2+1):
          for c in (31,32,48):
           check(fn,req(d,sg,dg,n,x,y),pair(MAX,MAX) if sg==MAX else pair(),c);count+=1
    for n in range(57):check(fn,(req(0,9,11,2,0,100)+b'X'*8)[:n],pair());count+=1
    for z in (0,24,STRIDE,2*STRIDE-1,2*STRIDE+1):
      check(fn,req(0,9,11,2,0,100),(pair()+b'X')[:z]);count+=1
    for i in range(4):
      s=bytearray(pair());struct.pack_into('<Q',s,(0,STRIDE,0,STRIDE)[i]+(8,8,16,16)[i],4097)
      check(fn,req(0,9,11,2,0,100),bytes(s));count+=1
    return count
def linux(fn):
    rng=random.Random(106);calls=0;cases={k:0 for k in ('forward','reverse','eof','gap','extend','inside','short_capacity','short_eof')}
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as td:
      fds=[os.open(Path(td)/str(i),os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600) for i in range(2)]
      try:
       for i in range(1024):
        d=i%2;sz=[rng.randrange(1,CAP+1) for _ in range(2)];pos=[rng.randrange(CAP+1) for _ in range(2)]
        x=rng.randrange(CAP);y=rng.randrange(CAP);n=rng.randrange(1,CAP+1)
        if i<6:
          d=0;sz=[64,32];x,y,n=((0,100,8),(64,8,8),(0,0,8),(0,32,8),(0,4095,8),(63,0,8))[i]
        payload=[rng.randbytes(z) for z in sz]
        for fd,z,p,v in zip(fds,sz,pos,payload):
          os.ftruncate(fd,0);assert os.pwrite(fd,v,0)==z;os.lseek(fd,p,os.SEEK_SET)
        g=[2*i+1,2*i+2]
        s=b''.join(state(g[j],sz[j],pos[j],payload[j]+b'Z'*(CAP-sz[j])) for j in range(2))
        q=req(d,g[d],g[1-d],n,x,y)
        m=os.copy_file_range(fds[d],fds[1-d],min(n,CAP-y),x,y)
        after=check(fn,q,s);calls+=1
        assert m==min(n,max(0,sz[d]-x),CAP-y)
        for j,fd in enumerate(fds):
          ag,az,ap=Q.unpack_from(after,j*STRIDE)
          assert (ag,az,ap)==(g[j]+bool(m and j!=d),os.fstat(fd).st_size,os.lseek(fd,0,os.SEEK_CUR))
          assert after[j*STRIDE+24:j*STRIDE+24+az]==os.pread(fd,CAP,0)
        assert after[d*STRIDE:(d+1)*STRIDE]==s[d*STRIDE:(d+1)*STRIDE]
        if m:assert check(fn,q,after)==after;calls+=1
        cases['forward' if d==0 else 'reverse']+=1
        k='eof' if not m else 'short_capacity' if m<n and m==CAP-y else 'short_eof' if m<n else 'gap' if y>sz[1-d] else 'extend' if y+m>sz[1-d] else 'inside'
        cases[k]+=1
       assert all(cases.values()),cases
      finally:
       for fd in fds:os.close(fd)
    return calls,cases
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(compiler)=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_cross_copy.hepta';data=source.read_bytes()
    objects={'cross':build(compiler,source,out/'cross.so')};fn=bind(out/'cross.so')
    calls=campaign(fn);lc,cases=linux(fn)
    controls=[
      ('direction','compare.le(v_dir,v_one)','compare.le(v_dir,v_cap)',req(2,9,11,1,0,0),pair()),
      ('source-version','compare.eq(v_ee,v_eg)','compare.eq(v_eg,v_eg)',req(0,8,11,1,0,100),pair()),
      ('dest-version','compare.eq(v_ef,v_eh)','compare.eq(v_eh,v_eh)',req(0,9,10,1,0,100),pair()),
      ('gap','compare.lt(v_ji,v_jy)','compare.lt(v_ji,v_ji)',req(0,9,11,1,0,100),pair()),
      ('source-byte','int.add.wrap(v_na,v_nx)','int.add.wrap(v_nc,v_nx)',req(0,9,11,1,0,100),pair()),
      ('size','select(v_iext,v_ie,v_isz)','select(v_iext,v_isz,v_isz)',req(0,9,11,1,0,100),pair()),
      ('generation','int.add.wrap(v_ig,v_io)','int.sub.wrap(v_ig,v_io)',req(0,9,11,1,0,100),pair()),
      ('exhausted','compare.lt(v_hg,v_hmax)','compare.le(v_hg,v_hmax)',req(0,9,MAX,1,0,100),pair(9,MAX))]
    # Direction mutant would otherwise access outside the state. Use a safe mutation
    # that rejects valid direction 1 instead of letting an illegal address through.
    controls[0]=('direction','compare.le(v_dir,v_one)','compare.lt(v_dir,v_one)',req(1,11,9,1,0,100),pair())
    for name,old,new,q,s in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so');objects[name]=build(compiler,p,so)
      try:check(bind(so),q,s)
      except AssertionError:pass
      else:raise AssertionError('missed mutation '+name)
      print('detected',name,flush=True)
    report={'compiler':sha(compiler),'objects':objects,'wire_native_calls':calls,'linux_native_calls':lc,'linux_cases':cases,'mutations':len(controls),'full_linux_acceptance':'HOLD','guest_vfs_checked':False}
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
