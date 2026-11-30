#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native serialized duplication into a known free FD; independent Linux oracle."""
import ctypes as C
import errno, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path

P=runpy.run_path(str(Path(__file__).with_name("test_vfs_ram_file.py")))
build,bind,sha=(P[k] for k in ("build","bind","sha"))
Q=struct.Struct("<4Q")
R=struct.Struct("<5Q")
S=struct.Struct("<4Q")
D=struct.Struct("<4Q")
HEADER=struct.Struct("<3Q")
MAX=(1<<64)-1
CAP=128

def guarded(v):
    return C.create_string_buffer(b"L"*5+v+b"R"*11,len(v)+16)
def payload(v):
    return v.raw[5:-11]
def refusal(e):
    return R.pack(0,(-e)&MAX,0,0,0)
def malformed():
    return R.pack(2,0,0,0,0)
def slotok(s):
    return s[3]==0 and s[2]<=3 and bool(s[1])==bool(s[2])

def oracle(q,t,cap):
    if cap<40:return 1,b"",t
    if len(q)!=32 or len(t)>2048 or len(t)%32:return 2,malformed(),t
    f,g,d,h=Q.unpack(q)
    if f>=len(t)//32 or d>=len(t)//32 or f==d:return 0,refusal(errno.EBADF),t
    src=S.unpack_from(t,f*32)
    if not slotok(src):return 2,malformed(),t
    if g!=src[0] or not src[2]:return 0,refusal(errno.EBADF),t
    dst=S.unpack_from(t,d*32)
    if not slotok(dst):return 2,malformed(),t
    if h!=dst[0]:return 0,refusal(errno.EBADF),t
    if dst[2]:return 0,refusal(errno.EBUSY),t
    if h==MAX:return 0,refusal(errno.EOVERFLOW),t
    out=bytearray(t)
    S.pack_into(out,d*32,h+1,src[1],src[2],0)
    return 0,R.pack(0,0,src[1],h+1,src[2]),bytes(out)

def invoke(fn,q,table,rc,reply,after,cap=40):
    inp=guarded(q);out=guarded(b"X"*cap)
    got=fn(C.addressof(inp)+5,len(q),C.addressof(out)+5,cap,C.addressof(table)+5,len(payload(table)))
    assert (got,inp.raw,out.raw,table.raw)==(rc,b"L"*5+q+b"R"*11,b"L"*5+reply+b"X"*(cap-len(reply))+b"R"*11,b"L"*5+after+b"R"*11),("native",q.hex(),got,rc)
    return payload(out)

def check(fn,q,t,cap=40):
    rc,reply,after=oracle(q,t,cap)
    invoke(fn,q,guarded(t),rc,reply,after,cap)
    return reply,after

def cases(fn):
    total=0
    good=S.pack(9,101,3,0)+S.pack(7,0,0,0)
    # Independently force every admitted/denied boundary, both directions.
    variants=[(9,101,3,0),(9,101,1,0),(9,101,2,0),(MAX,101,3,0),
              (9,0,0,0),(9,0,1,0),(9,101,0,0),(9,101,4,0),(9,101,3,1)]
    dests=[(7,0,0,0),(MAX,0,0,0),(7,222,2,0),(7,0,2,0),(7,222,0,0),(7,0,0,1)]
    for a in variants:
      for b in dests:
       for f,d in ((0,1),(1,0),(0,0),(0,2),(MAX,1)):
        t=S.pack(*a)+S.pack(*b)
        for g in (0,9,7,MAX):
         for h in (0,7,9,MAX):
          for c in (0,39,40,48):
           check(fn,Q.pack(f,g,d,h),t,c);total+=1
    for n in range(41):
        check(fn,(Q.pack(0,9,1,7)+b"X"*8)[:n],good);total+=1
    for n in (0,1,31,32,33,63,65,2048,2049):
        check(fn,Q.pack(0,9,1,7),(good+bytes(2049))[:n]);total+=1
    rng=random.Random(0xD09)
    for _ in range(2048):
        t=b"".join(S.pack(rng.randrange(64),rng.randrange(1,200),rng.randrange(1,4),0) if rng.randrange(2) else S.pack(rng.randrange(64),0,0,0) for _ in range(64))
        f,d=rng.sample(range(64),2)
        g=S.unpack_from(t,f*32)[0];h=S.unpack_from(t,d*32)[0]
        if rng.randrange(4)==0:g^=1
        if rng.randrange(4)==0:h^=1
        check(fn,Q.pack(f,g,d,h),t);total+=1
    return total

def linux(dup,life,route,data,seed):
    rng=random.Random(seed)
    tab=guarded(bytes(64*32)); shadow=bytearray(payload(tab))
    counts=dict(dup=0,close=0,read=0,write=0,mode_denied=0,stale_denied=0)
    storage=bytearray(b"original"+b"Z"*(CAP-8))
    gen=1000;size=8;pos=3
    def image():return HEADER.pack(gen,size,pos)+storage
    state=guarded(image())
    def lifecycle(fd,g,op,oid,mode):
        S.pack_into(shadow,fd*32,g+1,oid,mode,0)
        invoke(life,R.pack(fd,g,op,oid,mode),tab,0,R.pack(0,0,oid,g+1,mode),bytes(shadow))
    def lookup(fd,g,op,oid,mode):
        if oid:
            exp=R.pack(0,0,oid,g,mode)
        else:exp=refusal(errno.EBADF)
        rep=invoke(route,struct.pack("<3Q",fd,g,op),tab,0,exp,bytes(shadow))
        return R.unpack_from(rep)
    with tempfile.TemporaryDirectory() as td:
        path=Path(td)/"file";path.write_bytes(storage[:size])
        audit=os.open(path,os.O_RDWR)
        try:
            for i in range(96):
                mode=1+i%3
                f=os.open(path,{1:os.O_RDONLY,2:os.O_WRONLY,3:os.O_RDWR}[mode])
                d=None
                try:
                    assert f<64
                    sg=S.unpack_from(shadow,f*32)[0]
                    lifecycle(f,sg,0,501,mode);sg+=1
                    d=os.dup(f)
                    assert d<64 and d!=f
                    dg=S.unpack_from(shadow,d*32)[0]
                    q=Q.pack(f,sg,d,dg)
                    rc,rep,after=oracle(q,bytes(shadow),40)
                    assert rc==0 and rep==R.pack(0,0,501,dg+1,mode)
                    invoke(dup,q,tab,rc,rep,after)
                    shadow[:]=after;dg+=1;counts["dup"]+=1
                    # Repeating the same source/dest request cannot duplicate again.
                    rc,rep,after=oracle(q,bytes(shadow),40)
                    assert rep==refusal(errno.EBADF)
                    invoke(dup,q,tab,rc,rep,after)
                    os.close(f);lifecycle(f,sg,1,0,0);counts["close"]+=1
                    lookup(f,sg,0,0,0);counts["stale_denied"]+=1
                    f=None
                    os.lseek(d,pos,os.SEEK_SET)
                    for op in (0,1):
                        allowed=bool(mode&(1<<op))
                        lookup(d,dg,op,501 if allowed else 0,mode)
                        off=rng.randrange(100);n=rng.randrange(1,17);v=rng.randbytes(n)
                        if not allowed:
                            before=state.raw
                            try:os.pread(d,n,off) if op==0 else os.pwrite(d,v,off)
                            except OSError as e:assert e.errno==errno.EBADF
                            else:raise AssertionError("Linux permission")
                            assert state.raw==before
                            counts["mode_denied"]+=1
                        elif op==0:
                            actual=os.pread(d,n,off)
                            invoke(data,D.pack(7,gen,n,off),state,0,D.pack(0,len(actual),pos,gen)+actual,image(),32+CAP)
                            counts["read"]+=1
                        else:
                            assert os.pwrite(d,v,off)==n
                            prior=gen;gen+=1
                            if off>size:storage[size:off]=bytes(off-size)
                            storage[off:off+n]=v;size=max(size,off+n)
                            invoke(data,D.pack(8,prior,n,off)+v,state,0,D.pack(0,n,pos,gen),image(),32+CAP)
                            counts["write"]+=1
                        assert os.lseek(d,0,os.SEEK_CUR)==pos
                        assert os.pread(audit,CAP,0)==storage[:size]
                        assert os.fstat(audit).st_size==size
                    lifecycle(d,dg,1,0,0);counts["close"]+=1
                    lookup(d,dg,1,0,0);counts["stale_denied"]+=1
                finally:
                    if f is not None:os.close(f)
                    if d is not None:os.close(d)
        finally:os.close(audit)
    assert counts["dup"]==96
    return counts

def main():
    if sys.flags.optimize:raise RuntimeError("assertions required")
    c=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(c)=="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    src=Path(__file__).resolve().parents[1]/"src"
    names=dict(dup="vfs_fd_duplicate.hepta",life="vfs_fd_lifecycle.hepta",route="vfs_fd_route.hepta",data="vfs_ram_file_pwrite.hepta")
    objects={k:build(c,src/v,out/(k+".so")) for k,v in names.items()}
    fn={k:bind(out/(k+".so")) for k in names}
    total=cases(fn["dup"])
    rr=[linux(fn["dup"],fn["life"],fn["route"],fn["data"],0xD100+i) for i in range(4)]
    count={k:sum(x[k] for x in rr) for k in rr[0]}
    good=S.pack(9,101,3,0)+S.pack(7,0,0,0)
    mutants=[
      ("source-generation","compare.eq(ag,av)","compare.eq(av,av)",Q.pack(8,8,1,7),good),
      ("dest-generation","compare.eq(gg,gv)","compare.eq(gv,gv)",Q.pack(0,9,1,8),good),
      ("generation","int.add.wrap(kv,one)","int.add.wrap(kv,kv)",Q.pack(0,9,1,7),good),
      ("mode","call(kt,kmo,km)","call(kt,kmo,kv)",Q.pack(0,9,1,7),good),
      ("capacity","compare.lt(cgen,max)","compare.le(cgen,max)",Q.pack(0,9,1,MAX),S.pack(9,101,3,0)+S.pack(MAX,0,0,0)),
      ("busy","compare.eq(vdmode,vz)","compare.eq(vz,vz)",Q.pack(0,9,1,7),S.pack(9,101,3,0)+S.pack(7,222,2,0))]
    # In-range stale source, not a range rejection.
    mutants[0]=(*mutants[0][:3],Q.pack(0,8,1,7),good)
    source=(src/names["dup"]).read_text()
    for name,old,new,q,t in mutants:
        assert source.count(old)==1
        p=out/(name+".hepta");p.write_text(source.replace(old,new))
        objects[name]=build(c,p,out/(name+".so"))
        try:check(bind(out/(name+".so")),q,t)
        except AssertionError as e:assert e.args and e.args[0][0]=="native",e
        else:raise AssertionError("escaped "+name)
        print("detected",name,flush=True)
    report=dict(compiler=sha(c),objects=objects,wire_native_calls=total,linux=count,
                negative_controls=len(mutants),serialized_only=True,exact_empty_destination=True,
                reference_counting=False,guest_syscall=False,full_linux_acceptance="HOLD")
    (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
