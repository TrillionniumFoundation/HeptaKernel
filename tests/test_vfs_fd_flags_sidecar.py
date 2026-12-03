#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generation-bound descriptor flag sidecar; serialized, bounded ABI."""
import ctypes as C
import errno, fcntl, json, mmap, os, random, runpy, struct, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
h=runpy.run_path(str(ROOT/'tests/test_vfs_ram_file.py'))
build,bind,sha=(h[k] for k in ('build','bind','sha'))
Q=struct.Struct('<5Q'); R=struct.Struct('<3Q'); D=struct.Struct('<4Q'); F=struct.Struct('<2Q')
MAX=(1<<64)-1
def state(rows,flags): return b''.join(D.pack(*r) for r in rows)+b''.join(F.pack(*r) for r in flags)
def oracle(q,s,cap):
    if cap<24: return 1,b'',s
    bad=(2,R.pack(2,0,0),s)
    def err(e): return 0,R.pack(0,-e&MAX,0),s
    if len(q)!=40: return bad
    op,fd,g,arg,n=Q.unpack(q)
    if n>64 or len(s)!=48*n: return bad
    if op>1: return err(errno.EINVAL)
    if fd>=n: return err(errno.EBADF)
    gen,obj,mode,res=D.unpack_from(s,32*fd)
    if res or mode>3 or bool(obj)!=bool(mode): return bad
    if not mode or gen!=g: return err(errno.EBADF)
    off=32*n+16*fd
    sidegen,old=F.unpack_from(s,off)
    if sidegen!=gen or old>1: return bad
    if op==0: return 0,R.pack(0,0,old),s
    a=bytearray(s); F.pack_into(a,off,sidegen,arg&1)
    return 0,R.pack(0,0,0),bytes(a)
def guarded(x): return C.create_string_buffer(b'L'*7+x+b'R'*13,len(x)+20)
def check(fn,q,s,cap=24):
    a,b,c=guarded(q),guarded(b'?'*cap),guarded(s)
    rc,r,after=oracle(q,s,cap)
    got=fn(C.addressof(a)+7,len(q),C.addressof(b)+7,cap,C.addressof(c)+7,len(s))
    assert (got,a.raw,b.raw,c.raw)==(rc,guarded(q).raw,guarded(r+b'?'*(cap-len(r))).raw,guarded(after).raw)
    return rc,r,after
def campaign(fn):
    rng=random.Random(0xFDCE)
    calls=0
    for n in (0,1,2,17,64):
        for fd in range(n+1):
            for g in (0,1,MAX):
                rows=[(g,42,3,0)]*n
                for k in range(6):
                    a=rows[:]; flags=[(g,0)]*n
                    if fd<n:
                        if k==1: a[fd]=(g,0,0,0)
                        if k==2: a[fd]=(g,0,3,0)
                        if k==3: flags[fd]=((g+1)&MAX,0)
                        if k==4: flags[fd]=(g,2)
                        if k==5: flags[fd]=(g,1)
                    s=state(a,flags)
                    for op in (0,1,2):
                        for arg in (0,1,2,MAX):
                            check(fn,Q.pack(op,fd,g,arg,n),s); calls+=1
                    check(fn,Q.pack(1,fd,(g+1)&MAX,1,n),s);calls+=1
    s=state([(3,42,3,0)],[(3,0)])
    for l in range(49):
        for cap in (0,23,24,31):
            check(fn,(Q.pack(1,0,3,1,1)+bytes(9))[:l],s,cap);calls+=1
    for n in (0,1,2,65,MAX):
        for length in (0,31,47,48,49,96,3072,3073):
            check(fn,Q.pack(1,0,3,1,n),(s+bytes(3073))[:length]);calls+=1
    for _ in range(512):
        n=rng.randrange(1,65); fd=rng.randrange(n); g=rng.randrange(100)
        s=state([(g,42,3,0)]*n,[(g,rng.randrange(2)) for i in range(n)])
        for arg in (rng.getrandbits(64),0,1):
            _,_,s=check(fn,Q.pack(1,fd,g,arg,n),s);calls+=1
            check(fn,Q.pack(0,fd,g,MAX,n),s);calls+=1
    return calls
def linux(fn):
    histories=0
    with tempfile.TemporaryFile() as f:
        peer=os.dup(f.fileno())
        try:
            assert peer!=f.fileno()
            s=state([(3,101,3,0),(8,101,3,0)],[(3,0),(8,0)])
            for fd,g,real in ((0,3,f.fileno()),(1,8,peer)):
                fcntl.fcntl(real,fcntl.F_SETFD,0)
            for k in range(64):
                i=(k//8)%2; real=(f.fileno(),peer)[i]; other=(peer,f.fileno())[i]
                arg=(0,1,2,3,0x100,0x101,0x7fffffff,0x80000000)[k%8]
                before=fcntl.fcntl(other,fcntl.F_GETFD)
                rc,r,s=check(fn,Q.pack(1,i,(3,8)[i],arg,2),s)
                assert rc==0 and R.unpack(r)==(0,0,0)
                assert fcntl.fcntl(real,fcntl.F_SETFD,arg)==0
                for j,actual in enumerate((f.fileno(),peer)):
                    _,r,_=check(fn,Q.pack(0,j,(3,8)[j],0,2),s)
                    assert R.unpack(r)[2]==fcntl.fcntl(actual,fcntl.F_GETFD)
                assert fcntl.fcntl(other,fcntl.F_GETFD)==before
                histories+=1
        finally: os.close(peer)
    return histories
def edges(fn):
    prot=C.CDLL(None,use_errno=True).mprotect
    prot.argtypes=[C.c_void_p,C.c_size_t,C.c_int]; prot.restype=C.c_int
    ps=mmap.PAGESIZE
    for op in (0,1):
        for malformed in (False,True):
            with mmap.mmap(-1,6*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as m:
                base=C.addressof(C.c_char.from_buffer(m))
                n=64; q=Q.pack(op,63,3,1,n)
                s=state([(3,42,3,0)]*n,[(3,0)]*(n-1)+[((2 if malformed else 3),0)])
                qp=base+ps-len(q); rp=base+3*ps-24; sp=base+5*ps-len(s)
                C.memmove(qp,q,len(q)); C.memmove(sp,s,len(s))
                assert prot(base,ps,mmap.PROT_READ)==0
                for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
                rc,r,after=oracle(q,s,24)
                assert fn(qp,len(q),rp,24,sp,len(s))==rc
                assert C.string_at(rp,24)==r and C.string_at(sp,len(s))==after
                assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
    return 8
def lifecycle(fn,compiler,out):
    parent=runpy.run_path(str(ROOT/'tests/test_vfs_fd_duplicate_lowest.py'))
    for name in ('duplicate_lowest','lifecycle'):
        build(compiler,ROOT/('src/vfs_fd_'+name+'.hepta'),out/(name+'.so'))
    dup,close=bind(out/'duplicate_lowest.so'),bind(out/'lifecycle.so')
    tab=parent['pack_rows']([(3,42,3,0),(0,0,0,0)])
    _,r,tab=parent['check'](dup,parent['Q'].pack(0,3,1),tab)
    assert parent['R'].unpack(r)==(0,0,1,1,42)
    side=F.pack(3,0)+F.pack(1,0)  # fixture initializes sidecar, not kernel wiring
    _,_,allstate=check(fn,Q.pack(1,1,1,1,2),tab+side)
    side=allstate[len(tab):]
    tab=parent['close_row'](close,tab,1,1)
    _,r,_=check(fn,Q.pack(0,1,1,0,2),tab+side)
    assert R.unpack(r)==(0,-errno.EBADF&MAX,0)
    _,r,tab=parent['check'](dup,parent['Q'].pack(0,3,1),tab)
    assert parent['R'].unpack(r)==(0,0,1,3,42)
    _,r,_=check(fn,Q.pack(0,1,1,0,2),tab+side)
    assert R.unpack(r)==(0,-errno.EBADF&MAX,0)
    rc,r,_=check(fn,Q.pack(0,1,3,0,2),tab+side)
    assert rc==2 and R.unpack(r)==(2,0,0)
    # A deliberately explicit fixture reset, never inferred from stale flags.
    fresh=side[:16]+F.pack(3,0)
    _,r,_=check(fn,Q.pack(0,1,3,0,2),tab+fresh)
    assert R.unpack(r)==(0,0,0)
    return 1
def main():
    c=Path(sys.argv[1]).resolve(); out=Path(sys.argv[2]).resolve();out.mkdir(parents=True)
    assert sha(c)=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    src=ROOT/'src/vfs_fd_flags_sidecar.hepta'; data=src.read_text()
    obj=build(c,src,out/'flags.so'); fn=bind(out/'flags.so')
    calls=campaign(fn); histories=linux(fn); guarded_edges=edges(fn); lifecycle_histories=lifecycle(fn,c,out)
    live=state([(3,42,3,0),(4,42,3,0)],[(3,0),(4,1)])
    stale=state([(3,42,3,0)],[(2,0)])
    cases=[('stale-side','compare.eq(sidegen,fg)','compare.eq(fg,fg)',Q.pack(1,0,3,1,1),stale),
           ('mask','bit.and(wa,mask)','bit.or(wa,mask)',Q.pack(1,0,3,2,2),live),
           ('stale-fd','compare.eq(ig,il)','compare.eq(il,il)',Q.pack(1,0,2,1,2),live),
           ('wrong-slot','int.add.wrap(n32,fd16)','int.add.wrap(n32,fd32)',Q.pack(1,1,4,0,2),live)]
    # Three rows keep the wrong-slot mutant in bounds and distinguishable.
    cases[-1]=(*cases[-1][:3],Q.pack(1,1,4,0,3),state([(3,42,3,0),(4,42,3,0),(4,42,3,0)],[(3,0),(4,1),(4,1)]))
    for name,a,b,q,s in cases:
        assert data.count(a)==1
        p=out/(name+'.hepta'); p.write_text(data.replace(a,b)); so=out/(name+'.so');build(c,p,so)
        try: check(bind(so),q,s)
        except AssertionError: pass
        else: raise AssertionError(name+' not detected')
    report=dict(native_calls=calls,linux_histories=histories,guarded_edges=guarded_edges,lifecycle_histories=lifecycle_histories,compiled_controls=len(cases),objects=obj,compiler=sha(c),full_linux_acceptance='HOLD',concurrent=False,sidecar_lifecycle_integrated=False)
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__': main()
