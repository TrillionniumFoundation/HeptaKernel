#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native bounded append, independently checked against the original RAM-file oracle."""
import ctypes,json,mmap,random,runpy,sys
from pathlib import Path
T=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file_truncate.py')))
Q,R,MAX,state,build,bind,sha=[T[k] for k in ('Q','R','MAX','state','build','bind','sha')]
def req(g,n,p=b''):return Q.pack(6,g,n)+p
def oracle(q,s,c):
    if c<32 or len(q)<24 or not 24<=len(s)<=4120:return T['oracle'](q,s,c)
    op,e,n=Q.unpack_from(q)
    if op!=6:return T['oracle'](q,s,c)
    g,size,pos=Q.unpack_from(s);cap=len(s)-24
    def bad(k):return k,R.pack(k,0,0,0),s
    if size>cap or pos>cap or n>4096 or len(q)!=24+n:return bad(2)
    if e!=g:return bad(5)
    if n==0:return 0,R.pack(0,0,pos,g),s
    amount=min(n,cap-size)
    if not amount:return bad(7)
    if g==MAX:return bad(6)
    data=bytearray(s[24:]);data[size:size+amount]=q[24:24+amount]
    end=size+amount
    return 0,R.pack(0,amount,end,g+1),state(g+1,end,end,bytes(data))
def check(fn,q,s,c=4128):
    a=b'X'*3+q+b'X'*8
    src=ctypes.create_string_buffer(a,len(a));dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
    live=ctypes.create_string_buffer(b'X'*7+s+b'X'*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),b'X'*7+after+b'X'*5,a),(got,rc,q[:24].hex(),s[:24].hex(),c)
    return after
def append_edges(fn):
    prot=ctypes.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];prot.restype=ctypes.c_int
    ps=mmap.PAGESIZE
    with mmap.mmap(-1,9*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
        base=ctypes.addressof(ctypes.c_char.from_buffer(m))
        for i in (2,4,7):assert prot(base+i*ps,ps,0)==0
        q=req(9,4096,b'Q'*4096);s=state(9,1,0,b'A'+b'Z'*4095)
        rq,out,live=base+2*ps-len(q),base+4*ps-32,base+7*ps-len(s)
        ctypes.memmove(rq,q,len(q));ctypes.memmove(live,s,len(s))
        assert prot(base,2*ps,mmap.PROT_READ)==0
        rc,reply,after=oracle(q,s,32)
        assert fn(rq,len(q),out,32,live,len(s))==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,len(s))==after
        assert ctypes.string_at(rq,len(q))==q
        assert after[24:]==b'A'+b'Q'*4095
        rc,reply,after2=oracle(q,after,32)
        assert fn(rq,len(q),out,32,live,len(s))==rc
        assert ctypes.string_at(out,32)==reply and ctypes.string_at(live,len(s))==after2==after
        assert fn(rq,len(q),base+4*ps,0,live,len(s))==1
        assert ctypes.string_at(live,len(s))==after
    return 3
def campaign(fn):
    calls=0
    for g in (0,1,MAX-1,MAX):
      for cap in (0,1,8,64,4096):
       for size in (0,cap//2,cap,cap+1):
        for pos in (0,cap//2,cap,cap+1):
         s=state(g,size,pos,b'Z'*cap)
         for n in (0,1,cap//2,cap,cap+1,4097,MAX):
          for e in (g,(g+1)&MAX):
           for c in (0,31,32,4128):
            q=req(e,n,bytes([0x91])*min(n,4097));check(fn,q,s,c);calls+=1
    rng=random.Random(95)
    for _ in range(100):
      s=state(1,0,0,rng.randbytes(128))
      for i in range(100):
        g,sz,pos=Q.unpack_from(s);op=rng.randrange(8)
        n=rng.randrange(-128,129) if 2<=op<=4 else rng.randrange(160)
        q=Q.pack(op,g,n&MAX)+(rng.randbytes(n) if op in (1,6) else b'')
        s=check(fn,q,s,rng.choice([32,64,4128]));check(fn,q,s);calls+=2
    for ql in range(33):
      for sl in (0,23,24,25,4120,4121):
        check(fn,(req(1,8,b'ABCDEFGH')+b'Z')[:ql],(state(1,0,0,b'Z'*4096)+b'Z')[:sl]);calls+=1
    s=state(9,3,0,b'ABCxxxxx')
    s=check(fn,req(9,2,b'DE'),s);calls+=1
    assert Q.unpack_from(s)==(10,5,5) and s[24:]==b'ABCDExxx'
    s=check(fn,Q.pack(2,10,1),s);calls+=1
    assert check(fn,req(11,0),s)==s;calls+=1
    s=check(fn,req(11,5,b'FGHIJ'),s);calls+=1
    assert Q.unpack_from(s)==(12,8,8) and s[24:]==b'ABCDEFGH'
    assert check(fn,req(11,1,b'K'),s)==s;calls+=1
    return calls+append_edges(fn)+T['guard_edges'](fn)+T['S']['P']['edges'](fn)
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    digest=sha(compiler);assert digest=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_append.hepta';data=source.read_bytes()
    objects={'append':build(compiler,source,out/'append.so')};calls=campaign(bind(out/'append.so'))
    s=state(9,3,1,b'ABCDEFGH')
    controls=[
      ('stale','compare.eq(av_ex,av_g)','compare.eq(av_g,av_g)',req(8,1,b'Q'),s),
      ('cursor','choose(ax_q,ax_r,ax_s,ax_rd,ax_n,ax_g,ax_sz,ax_sz,ax_cap)','choose(ax_q,ax_r,ax_s,ax_rd,ax_n,ax_g,ax_sz,ax_pos,ax_cap)',req(9,1,b'Q'),s),
      ('wire','compare.eq(aw_ql,aw_want)','compare.ge(aw_ql,aw_want)',req(9,1,b'QQ'),s),
      ('empty','unchanged(ae_r,ae_g,ae_pos)','unchanged(ae_r,ae_g,ae_sz)',req(9,0),s),
      ('generation','int.add.wrap(b15_g,b15_one)','int.mul.wrap(b15_g,b15_one)',req(9,1,b'Q'),s),
      ('append-read','compare.eq(ax_zero,ax_one)','compare.eq(ax_zero,ax_zero)',req(9,1,b'Q'),s),
      ('count-limit','compare.le(as_n,as_max)','compare.le(as_n,as_n)',req(9,4097,b'Q'*4097),s),
      ('exhaustion','compare.lt(b13_g,b13_mx)','compare.le(b13_g,b13_mx)',req(MAX,1,b'Q'),state(MAX,3,1,b'ABCDEFGH'))]
    for name,old,new,q,s in controls:
      old,new=old.encode(),new.encode();assert data.count(old)==1
      p=out/(name+'.hepta');p.write_bytes(data.replace(old,new));so=out/(name+'.so');objects[name]=build(compiler,p,so)
      try:check(bind(so),q,s)
      except AssertionError:pass
      else:raise AssertionError(name+' escaped')
    report=dict(native_calls=calls,negative_controls=len(controls),objects=objects,compiler=digest,actual_append=True,exclusive_owner_required=True,disjoint_buffers_required=True,atomic_multiwriter_append=False,live_vfs=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
