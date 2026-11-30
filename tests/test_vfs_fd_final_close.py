#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Serialized whole-table close and surviving-alias enumeration, not reclamation."""
import ctypes, errno, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_cross_copy.py')))
build,bind,sha=[P[k] for k in ('build','bind','sha')]
Q=struct.Struct('<2Q'); R=struct.Struct('<5Q'); SLOT=struct.Struct('<4Q')
MAX=(1<<64)-1
def table(rows):return b''.join(SLOT.pack(*x) for x in rows)
def oracle(q,s,c):
    if c<40:return 1,b'',s
    def malformed():return 2,R.pack(2,0,0,0,0),s
    def refuse(e):return 0,R.pack(0,(-e)&MAX,0,0,0),s
    if len(q)!=16 or len(s)>2048 or len(s)%32:return malformed()
    f,g=Q.unpack(q)
    rows=list(SLOT.iter_unpack(s))
    if f>=len(rows):return refuse(errno.EBADF)
    old,obj,mode,_=rows[f]
    if old!=g or not obj:return refuse(errno.EBADF)
    if old==MAX:return refuse(errno.EOVERFLOW)
    if any(res or md>3 or bool(o)!=bool(md) or (o==obj and md!=mode) for _,o,md,res in rows):return malformed()
    remain=sum(i!=f and o==obj for i,(_,o,_,_) in enumerate(rows))
    rows[f]=(g+1,0,0,0)
    return 0,R.pack(0,0,obj,g+1,remain),table(rows)
def check(fn,q,s,c=48):
    a=b'A'*3+q+b'B'*7
    src=ctypes.create_string_buffer(a,len(a))
    dst=ctypes.create_string_buffer(b'D'*(c+12),c+12)
    live=ctypes.create_string_buffer(b'L'*7+s+b'R'*5,len(s)+12)
    rc,rep,after=oracle(q,s,c)
    got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ctypes.addressof(live)+7,len(s))
    assert (got,dst.raw,live.raw,src.raw)==(rc,b'D'*5+rep+b'D'*(c+7-len(rep)),b'L'*7+after+b'R'*5,a),('native',q.hex(),got,rc)
    return after
def campaign(fn):
    rng=random.Random(0xC105E); count=0
    def test(q,s,c=48):
        nonlocal count
        count+=1
        return check(fn,q,s,c)
    # Every possible number of surviving aliases, both boundary positions.
    for n in range(1,65):
        for f in (0,n-1):
            rows=[(i+1,99,3,0) for i in range(n)]
            s=table(rows);q=Q.pack(f,f+1)
            for c in (0,39,40,48):test(q,s,c)
            t=test(q,s);test(q,t)
    for _ in range(512):
        n=rng.randrange(1,65);f=rng.randrange(n)
        rows=[(rng.randrange(1,100),rng.randrange(1,5),3,0) for i in range(n)]
        for i in range(n):
            if rng.randrange(4)==0:rows[i]=(rows[i][0],0,0,0)
        g=rows[f][0];s=table(rows)
        test(Q.pack(f,g),s);test(Q.pack(f,g-1),s);test(Q.pack(n,g),s)
    base=table([(7,99,3,0),(9,99,3,0),(2,0,0,0)])
    for row in ((9,99,2,0),(9,0,1,0),(9,1,0,0),(9,1,4,0),(9,1,1,1)):
        test(Q.pack(0,7),table([(7,99,3,0),row]))
    test(Q.pack(0,MAX),table([(MAX,99,3,0)]))
    for n in range(18):test((Q.pack(0,7)+b'X')[:n],base)
    for s in (b'',base[:-1],base+b'X',bytes(2080)):test(Q.pack(0,7),s)
    return count
def linux(fn):
    calls=0
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)/'f';p.write_bytes(b'abcdef')
        for n in range(1,9):
            for _ in range(8):
                f=os.open(p,os.O_RDONLY);fds=[f]
                try:
                    for i in range(n-1):fds.append(os.dup(f))
                    other=os.open(p,os.O_RDONLY)
                    try:
                        rows=[(0,0,0,0)]*64
                        assert max(fds+[other])<64
                        for x in fds:rows[x]=(1,99,1,0)
                        rows[other]=(1,100,1,0)
                        s=table(rows)
                        for j,x in enumerate(fds):
                            s=check(fn,Q.pack(x,1),s);calls+=1
                            os.close(x)
                            assert list(SLOT.iter_unpack(s))[x]==(2,0,0,0)
                            assert sum(o==99 for _,o,_,_ in SLOT.iter_unpack(s))==n-j-1
                            if j+1<n:assert os.pread(fds[j+1],3,0)==b'abc'
                            assert os.pread(other,3,0)==b'abc'
                            fds[j]=-1
                    finally:os.close(other)
                finally:
                    for x in fds:
                        if x>=0:os.close(x)
    return calls
def main():
    c=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(c)=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    p=Path(__file__).resolve().parents[1]/'src/vfs_fd_final_close.hepta'
    objects={'close':build(c,p,out/'close.so')}
    fn=bind(out/'close.so');n=campaign(fn);l=linux(fn)
    controls=[
      ('count','select(alias,one,zeroa)','select(alias,zeroa,zeroa)',Q.pack(0,7),table([(7,99,3,0),(9,99,3,0)])),
      ('self','compare.ne(ai,af)','compare.eq(ai,ai)',Q.pack(0,7),table([(7,99,3,0)])),
      ('stale','compare.eq(tg,oldgen)','compare.eq(oldgen,oldgen)',Q.pack(0,6),table([(7,99,3,0)])),
      ('shape','bool.and(v1,v2)','bool.or(v1,v2)',Q.pack(0,7),table([(7,99,3,0),(9,88,3,1)])),
      ('alias-mode','bool.or(otherobj,samemode)','bool.or(otherobj,same)',Q.pack(0,7),table([(7,99,3,0),(9,99,2,0)])),
      ('generation','int.add.wrap(kv,kone)','int.sub.wrap(kv,kone)',Q.pack(0,7),table([(7,99,3,0)])),
    ]
    data=p.read_text()
    for name,old,new,q,s in controls:
        assert data.count(old)==1
        mp=out/(name+'.hepta');mp.write_text(data.replace(old,new))
        objects[name]=build(c,mp,out/(name+'.so'))
        try:check(bind(out/(name+'.so')),q,s)
        except AssertionError as e:assert e.args[0][0]=='native',e
        else:raise AssertionError('missed '+name)
        print('detected',name,flush=True)
    report=dict(compiler=sha(c),native_calls=n+l,linux_close_calls=l,objects=objects,negative_controls=len(controls),serialized_only=True,global_reclamation=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
