#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native serialized descriptor install/close with generation-bound routing."""
import ctypes, errno, hashlib, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_cross_copy.py')))
build,bind,sha=[P[k] for k in ('build','bind','sha')]
Q=struct.Struct('<5Q'); R=struct.Struct('<5Q'); SLOT=struct.Struct('<4Q')
MAX=(1<<64)-1
def err(e):return R.pack(0,(-e)&MAX,0,0,0)
def reply(g,o,m):return R.pack(0,0,o,g,m)
def malformed():return R.pack(2,0,0,0,0)
def exercise(life,route,seed,steps):
    rng=random.Random(seed); slots=[(0,0,0,0)]*64;calls=0;counts={}
    def count(k):counts[k]=counts.get(k,0)+1
    def snapshot():return b''.join(SLOT.pack(*s) for s in slots)
    # Keep one actual native descriptor table across calls, including route lookups.
    table=ctypes.create_string_buffer(b'Z'*5+snapshot()+b'X'+b'Z'*11,2065)
    def inject():
        ctypes.memmove(ctypes.addressof(table)+5,snapshot(),2048)
    def invoke(fn,q,expected,old,new=None,capacity=40,table_len=None):
        nonlocal calls
        if new is None:new=old
        if table_len is None:table_len=len(old)
        inp=b'X'*3+q+b'X'*7
        a=ctypes.create_string_buffer(inp,len(inp))
        b=ctypes.create_string_buffer(b'Y'*(capacity+13),capacity+13)
        tail=(b'X' if len(old)==2048 else b'')+b'Z'*11
        assert table.raw==b'Z'*5+old+tail,('prior table mismatch',seed,calls)
        c=table
        rc=fn(ctypes.addressof(a)+3,len(q),ctypes.addressof(b)+4,capacity,ctypes.addressof(c)+5,table_len)
        calls+=1
        code=1 if capacity<40 else struct.unpack_from('<Q',expected)[0]
        rep=b'' if capacity<40 else expected
        assert (rc,a.raw,b.raw,c.raw)==(code,inp,b'Y'*4+rep+b'Y'*(capacity+9-len(rep)),b'Z'*5+new+tail),('native',seed,calls,q.hex(),rc,code)
    def lookup(fd,g,op):
        s=slots[fd]; gen,obj,mode,res=s
        result=reply(gen,obj,mode) if mode and g==gen and (op==2 or mode&(1<<op)) else err(errno.EBADF)
        invoke(route,struct.pack('<3Q',fd,g,op),result,snapshot())
    def transition(fd,g,op,obj,mode):
        old=snapshot()
        if op not in (0,1) or (op==0 and (not obj or mode not in (1,2,3))) or (op==1 and (obj or mode)):
            result=malformed();count('malformed')
        elif fd>=len(slots):
            result=err(errno.EBADF);count('range')
        else:
            gen,oid,md,res=slots[fd]
            if res or md>3 or bool(oid)!=bool(md):
                result=malformed();count('slot_shape')
            elif g!=gen:
                result=err(errno.EBADF);count('stale')
            elif (op==0 and md) or (op==1 and not md):
                result=err(errno.EBUSY if op==0 else errno.EBADF);count('busy' if op==0 else 'closed')
            elif gen==MAX:
                result=err(errno.EOVERFLOW);count('overflow')
            else:
                slots[fd]=(gen+1,obj,mode,0)
                result=reply(gen+1,obj,mode);count('install' if op==0 else 'close')
        invoke(life,Q.pack(fd,g,op,obj,mode),result,old,snapshot())
        if fd<64 and not slots[fd][3] and slots[fd][2]<=3 and bool(slots[fd][1])==bool(slots[fd][2]):
            for routeop in (0,1,2):
                lookup(fd,slots[fd][0],routeop)
                if g!=slots[fd][0]:lookup(fd,g,routeop)
    transition(0,0,0,123,1)
    transition(0,0,1,0,0)
    transition(0,1,0,456,3)
    transition(0,1,1,0,0)
    transition(0,2,0,456,2)
    transition(0,3,1,0,0)
    slots[63]=(MAX,0,0,0);inject();transition(63,MAX,0,1,1)
    slots[63]=(MAX,99,3,0);inject();transition(63,MAX,1,0,0)
    for bad in [(9,0,1,0),(9,1,0,0),(9,1,4,0),(9,1,1,1)]:
        slots[62]=bad;inject();transition(62,9,1,0,0)
    slots[62]=(0,0,0,0)
    slots[63]=(0,0,0,0)
    inject()
    old=snapshot()
    for q in (b'',Q.pack(0,0,0,1,1)[:-1],Q.pack(0,0,0,1,1)+b'X'):
        invoke(life,q,malformed(),old)
    for c in (0,1,39):invoke(life,Q.pack(0,4,0,2,3),b'',old,capacity=c)
    for n in (1,31,33,2049):invoke(life,Q.pack(0,4,0,2,3),malformed(),old+b'X',table_len=n)
    for i in range(steps):
        fd=rng.randrange(64);g=slots[fd][0];op=0 if not slots[fd][2] else 1
        if i%7==0:g=max(0,g-1)
        if i%11==0:op=1-op
        if i%13==0:fd=MAX
        obj,mode=(rng.randrange(1,1<<40),rng.randrange(1,4)) if op==0 else (0,0)
        if i%17==0:mode=4
        transition(fd,g,op,obj,mode)
    # Cross-check actual kernel FD reuse and permissions against the native table.
    with tempfile.TemporaryDirectory() as td:
        path=Path(td)/'file';path.write_bytes(b'abc')
        f=os.open(path,os.O_RDONLY)
        assert 0<=f<64
        if slots[f][2]:transition(f,slots[f][0],1,0,0)
        try:
            transition(f,slots[f][0],0,1234,1)
            oldgen=slots[f][0]
            assert os.pread(f,3,0)==b'abc'
            try:os.pwrite(f,b'z',0)
            except OSError as e:assert e.errno==errno.EBADF
            else:raise AssertionError('Linux read-only write accepted')
        finally:os.close(f)
        transition(f,oldgen,1,0,0)
        f2=os.open(path,os.O_WRONLY)
        try:
            assert f2==f
            transition(f2,slots[f2][0],0,5678,2)
            lookup(f2,oldgen,0);lookup(f2,oldgen,1)
            assert os.pwrite(f2,b'z',0)==1
            try:os.pread(f2,1,0)
            except OSError as e:assert e.errno==errno.EBADF
            else:raise AssertionError('Linux write-only read accepted')
        finally:os.close(f2)
        transition(f2,slots[f2][0],1,0,0);count('linux_reuse')
    return calls,counts
def main():
    c=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(c)=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    root=Path(__file__).resolve().parents[1]/'src'
    p=root/'vfs_fd_lifecycle.hepta';r=root/'vfs_fd_route.hepta'
    objects={'life':build(c,p,out/'life.so'),'route':build(c,r,out/'route.so')}
    life,route=bind(out/'life.so'),bind(out/'route.so')
    results=[exercise(life,route,0xFD00+i,512) for i in range(8)]
    counts={k:sum(v.get(k,0) for _,v in results) for k in sorted(set().union(*(v for _,v in results)))}
    assert {'install','close','stale','busy','closed','overflow','slot_shape','malformed','range','linux_reuse'}<=counts.keys()
    controls=[('stale','compare.eq(gg,old)','compare.eq(old,old)'),('generation','int.add.wrap(kv,one)','int.add.wrap(kv,kz)'),('capacity','compare.lt(cv,max)','compare.le(cv,max)'),('object','call(kt,koo,kobj)','call(kt,koo,kv)')]
    # generation mutant uses zero defined before the add.
    data=p.read_text()
    for name,old,new in controls:
        assert data.count(old)==1
        m=data.replace(old,new)
        if name=='generation':m=m.replace('  next:u64 = int.add.wrap(kv,kz)','  kz0:u64 = const() {"value":0}\n  next:u64 = int.add.wrap(kv,kz0)')
        mp=out/(name+'.hepta');mp.write_text(m)
        objects[name]=build(c,mp,out/(name+'.so'))
        try:exercise(bind(out/(name+'.so')),route,0xFD00,64)
        except AssertionError as e:assert e.args and isinstance(e.args[0],tuple) and e.args[0][0]=='native',e
        else:raise AssertionError('missed mutation '+name)
        print('detected',name,flush=True)
    report=dict(compiler=sha(c),native_calls=sum(n for n,_ in results),counts=counts,objects=objects,negative_controls=len(controls),persistent_native_table=True,serialized_only=True,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()

