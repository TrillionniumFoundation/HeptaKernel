#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact occupied descriptor replacement, serialized caller, Linux dup2 differential."""
import errno, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name("test_vfs_fd_duplicate.py")))
Q,R,S,MAX,guarded,payload,invoke,refusal,malformed,slotok,build,bind,sha=(P[k] for k in ("Q","R","S","MAX","guarded","payload","invoke","refusal","malformed","slotok","build","bind","sha"))
def oracle(q,t,cap):
    if cap<40:return 1,b"",t
    if len(q)!=32 or len(t)>2048 or len(t)%32:return 2,malformed(),t
    f,g,d,h=Q.unpack(q)
    if f>=len(t)//32 or d>=len(t)//32 or f==d:return 0,refusal(errno.EBADF),t
    src=S.unpack_from(t,f*32)
    if not slotok(src):return 2,malformed(),t
    if not src[2] or g!=src[0]:return 0,refusal(errno.EBADF),t
    dst=S.unpack_from(t,d*32)
    if not slotok(dst):return 2,malformed(),t
    if not dst[2] or h!=dst[0]:return 0,refusal(errno.EBADF),t
    if h==MAX:return 0,refusal(errno.EOVERFLOW),t
    out=bytearray(t);S.pack_into(out,d*32,h+1,src[1],src[2],0)
    return 0,R.pack(0,0,src[1],h+1,src[2]),bytes(out)
def check(fn,q,t,cap=40):
    rc,reply,after=oracle(q,t,cap);invoke(fn,q,guarded(t),rc,reply,after,cap)
def campaign(fn):
    # Reuse the parent's exhaustive input enumeration with independent oracle.
    cases=P["cases"]; old=cases.__globals__["check"]
    cases.__globals__["check"]=check
    try:return cases(fn)
    finally:cases.__globals__["check"]=old
def linux(replace,life,route,data):
    count=dict(replace=0,stale=0,old_alias=0,new_read=0,new_write=0,mode_denied=0)
    rng=random.Random(401)
    D=struct.Struct("<4Q")
    for i in range(192):
      with tempfile.TemporaryDirectory() as td:
        pa=Path(td)/"a";pb=Path(td)/"b";a=rng.randbytes(64);b=rng.randbytes(64)
        pa.write_bytes(a);pb.write_bytes(b)
        mode=1+i%3
        f=os.open(pa,{1:os.O_RDONLY,2:os.O_WRONLY,3:os.O_RDWR}[mode])
        d=os.open(pb,os.O_RDWR);k=os.dup(d)
        try:
          assert len({f,d,k})==3 and max(f,d,k)<64
          shadow=bytearray(2048);tab=guarded(bytes(shadow))
          for fd,oid,m in ((f,501,mode),(d,502,3),(k,502,3)):
            S.pack_into(shadow,fd*32,1,oid,m,0)
            invoke(life,R.pack(fd,0,0,oid,m),tab,0,R.pack(0,0,oid,1,m),bytes(shadow))
          q=Q.pack(f,1,d,1);rc,rep,after=oracle(q,bytes(shadow),40)
          assert rep==R.pack(0,0,501,2,mode)
          assert os.dup2(f,d)==d
          invoke(replace,q,tab,rc,rep,after);shadow[:]=after;count["replace"]+=1
          rc,rep,after=oracle(q,bytes(shadow),40)
          assert rep==refusal(errno.EBADF)
          invoke(replace,q,tab,rc,rep,after);count["stale"]+=1
          invoke(route,struct.pack("<3Q",d,1,0),tab,0,refusal(errno.EBADF),bytes(shadow))
          invoke(route,struct.pack("<3Q",k,1,0),tab,0,R.pack(0,0,502,1,3),bytes(shadow))
          assert os.pread(k,64,0)==b
          old=guarded(struct.pack("<3Q",7,64,0)+b)
          invoke(data,D.pack(7,7,64,0),old,0,D.pack(0,64,0,7)+b,payload(old),96)
          count["old_alias"]+=1
          # Close source; replacement remains live. Old target alias remains independent.
          os.close(f)
          S.pack_into(shadow,f*32,2,0,0,0)
          invoke(life,R.pack(f,1,1,0,0),tab,0,R.pack(0,0,0,2,0),bytes(shadow))
          f=None
          state=guarded(struct.pack("<3Q",9,64,0)+a)
          for op in (0,1):
            allowed=bool(mode&(1<<op))
            exp=R.pack(0,0,501,2,mode) if allowed else refusal(errno.EBADF)
            invoke(route,struct.pack("<3Q",d,2,op),tab,0,exp,bytes(shadow))
            if not allowed:
              try:os.pread(d,4,8) if op==0 else os.pwrite(d,b"test",8)
              except OSError as e:assert e.errno==errno.EBADF
              else:raise AssertionError("access")
              count["mode_denied"]+=1
            elif op==0:
              v=os.pread(d,4,8);assert v==a[8:12]
              invoke(data,D.pack(7,9,4,8),state,0,D.pack(0,4,0,9)+v,payload(state),96)
              count["new_read"]+=1
            else:
              assert os.pwrite(d,b"test",8)==4
              a=a[:8]+b"test"+a[12:]
              invoke(data,D.pack(8,9,4,8)+b"test",state,0,D.pack(0,4,0,10),struct.pack("<3Q",10,64,0)+a,96)
              count["new_write"]+=1
          assert pa.read_bytes()==a and pb.read_bytes()==b and os.pread(k,64,0)==b
        finally:
          if f is not None:os.close(f)
          os.close(d);os.close(k)
    return count
def main():
    if sys.flags.optimize:raise RuntimeError("assertions required")
    c=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(c)=="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    src=Path(__file__).resolve().parents[1]/"src"
    names=dict(replace="vfs_fd_replace.hepta",life="vfs_fd_lifecycle.hepta",route="vfs_fd_route.hepta",data="vfs_ram_file_pwrite.hepta")
    objects={k:build(c,src/v,out/(k+".so")) for k,v in names.items()}
    fn={k:bind(out/(k+".so")) for k in names}
    calls=campaign(fn["replace"]);counts=linux(**fn)
    live=S.pack(9,101,3,0)+S.pack(7,222,2,0)
    empty=S.pack(9,101,3,0)+S.pack(7,0,0,0)
    mutants=[
      ("source-generation","compare.eq(ag,av)","compare.eq(av,av)",Q.pack(0,8,1,7),live),
      ("dest-generation","compare.eq(gg,gv)","compare.eq(gv,gv)",Q.pack(0,9,1,8),live),
      ("generation","int.add.wrap(kv,one)","int.add.wrap(kv,kv)",Q.pack(0,9,1,7),live),
      ("mode","call(kt,kmo,km)","call(kt,kmo,kv)",Q.pack(0,9,1,7),live),
      ("capacity","compare.lt(cgen,max)","compare.le(cgen,max)",Q.pack(0,9,1,MAX),S.pack(9,101,3,0)+S.pack(MAX,222,2,0)),
      ("occupied","compare.ne(vdmode,vz)","compare.eq(vz,vz)",Q.pack(0,9,1,7),empty)]
    source=(src/names["replace"]).read_text()
    for name,old,new,q,t in mutants:
        assert source.count(old)==1
        p=out/(name+".hepta");p.write_text(source.replace(old,new))
        objects[name]=build(c,p,out/(name+".so"))
        try:check(bind(out/(name+".so")),q,t)
        except AssertionError as e:assert e.args and e.args[0][0]=="native",e
        else:raise AssertionError("escaped "+name)
        print("detected",name,flush=True)
    report=dict(compiler=sha(c),objects=objects,wire_native_calls=calls,linux=counts,
                negative_controls=len(mutants),serialized_only=True,exact_occupied_destination=True,
                reference_counting=False,guest_syscall=False,full_linux_acceptance="HOLD")
    (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
