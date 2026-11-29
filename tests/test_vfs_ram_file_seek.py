#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import ctypes,json,random,runpy,sys
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file.py')))
Q,R,MAX,state,build,bind,sha=[P[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(op,g,n):return Q.pack(op,g,n&MAX)
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return P['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op<2:return P['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);capacity=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if op not in (2,3,4) or size>capacity or pos>capacity or len(q)!=24:return bad(2)
    if e!=g:return bad(5)
    target=(0,pos,size)[op-2]+int.from_bytes(q[16:24],'little',signed=True)
    if not 0<=target<=capacity:return bad(8)
    if target==pos:return 0,R.pack(0,0,pos,g),s
    if g==MAX:return bad(6)
    return 0,R.pack(0,0,target,g+1),state(g+1,size,target,s[24:])
def check(fn,q,s,c=4128):
    x=b'X';a=x*3+q+x*8
    src=ctypes.create_string_buffer(a,len(a));dst=ctypes.create_string_buffer(x*(c+14),c+14)
    live=ctypes.create_string_buffer(x*7+s+x*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,x*5+rep+x*(c+9-len(rep)),x*7+after+x*5,a),(got,rc,q[:24].hex(),s[:24].hex(),c)
    return after
def campaign(fn):
    calls=0
    for g in (0,1,MAX-1,MAX):
      for c in (0,1,8,64,4096):
       for size in (0,c//2,c,c+1):
        for pos in (0,c//2,c,c+1):
         s=state(g,size,pos,b'Z'*c)
         for op in (2,3,4,5):
          for n in (-(1<<63),-c-1,-c,-1,0,1,c,c+1,(1<<63)-1):
           for e in (g,(g+1)&MAX):
            for r in (0,31,32,4128):
             check(fn,req(op,e,n),s,r);calls+=1
    for op in range(6):
     for ql in range(33):
      for sl in (0,23,24,25,4120,4121):
       check(fn,(req(op,1,0)+b'Z'*9)[:ql],(state(1,0,0,b'Z'*4096)+b'Z')[:sl]);calls+=1
    rng=random.Random(93)
    for _ in range(100):
     s=state(1,0,0,rng.randbytes(128))
     for i in range(100):
      g,size,pos=Q.unpack_from(s);op=rng.randrange(5)
      n=rng.randrange(160) if op<2 else rng.randrange(-128,129)
      q=req(op,g,n)+(rng.randbytes(n) if op==1 else b'')
      s=check(fn,q,s,rng.choice([32,64,4128]));check(fn,q,s);calls+=2
    s=state(9,2,0,b'AB'+b'Z'*6)
    for op,n,p in ((2,5,b''),(1,2,b'CD'),(4,-7,b''),(0,7,b''),(3,-4,b''),(0,4,b'')):
      g,_,_=Q.unpack_from(s);s=check(fn,req(op,g,n)+p,s);calls+=1
    assert s[24:31]==b'AB\0\0\0CD'
    return calls+P['edges'](fn)
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=sha(compiler);assert digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_seek.hepta';data=source.read_bytes()
    objects={'seek':build(compiler,source,out/'seek.so')};calls=campaign(bind(out/'seek.so'))
    s=state(9,3,2,b'ABCDEFGH')
    controls=[
      ('cur','select(sb_iscur,sb_pos,sb_zero)','select(sb_iscur,sb_zero,sb_zero)',req(3,9,1),s),
      ('end','select(sb_isend,sb_sz,sb_partial)','select(sb_isend,sb_pos,sb_partial)',req(4,9,1),s),
      ('neg','compare.le(sn_mag,sn_base)','compare.le(sn_base,sn_base)',req(3,9,-3),s),
      ('pos','compare.le(sx_n,sx_space)','compare.le(sx_space,sx_space)',req(4,9,6),s),
      ('stale','compare.eq(sv_ex,sv_g)','compare.eq(sv_g,sv_g)',req(2,8,1),s),
      ('gen','int.add.wrap(sk_g,sk_one)','int.mul.wrap(sk_g,sk_one)',req(2,9,1),s),
      ('noop','compare.eq(sc_pos,sc_target)','compare.eq(sc_pos,sc_pos)',req(2,9,1),s),
      ('overflow','compare.lt(sg_g,sg_max)','compare.le(sg_g,sg_max)',req(2,MAX,1),state(MAX,3,2,b'ABCDEFGH'))]
    for name,old,new,q,s in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so')
      objects[name]=build(compiler,p,so)
      try:check(bind(so),q,s)
      except AssertionError:pass
      else:raise AssertionError(name+' escaped')
    report=dict(native_calls=calls,negative_controls=len(controls),objects=objects,compiler=digest,actual_payload_copy=True,actual_bounded_seek=True,exclusive_owner_required=True,disjoint_buffers_required=True,live_vfs=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
