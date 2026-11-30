#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Persistent FD reuse -> actual native positional data, serialized fixture."""
import ctypes as C
import errno, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path

P = runpy.run_path(str(Path(__file__).with_name("test_vfs_ram_file.py")))
build, bind, sha = (P[k] for k in ("build", "bind", "sha"))
Q = struct.Struct("<5Q")
ROUTE = struct.Struct("<3Q")
DATA = struct.Struct("<4Q")
STATE = struct.Struct("<3Q")
CAP = 128
MAX = (1 << 64) - 1
BAD = (0, (-errno.EBADF) & MAX, 0, 0, 0)

def guarded(raw):
    return C.create_string_buffer(b"L"*7 + raw + b"R"*11, len(raw)+18)

def raw(buf):
    return buf.raw[7:-11]

def call(fn, query, live, expected, after, capacity):
    inp = guarded(query)
    out = guarded(b"X"*capacity)
    rc = fn(C.addressof(inp)+7, len(query), C.addressof(out)+7, capacity,
            C.addressof(live)+7, len(raw(live)))
    assert (rc, inp.raw, out.raw, live.raw) == (
        struct.unpack_from("<Q",expected)[0], b"L"*7+query+b"R"*11,
        b"L"*7+expected+b"X"*(capacity-len(expected))+b"R"*11,
        b"L"*7+after+b"R"*11), ("native", query.hex(), rc)
    return Q.unpack_from(raw(out)) if capacity==40 else raw(out)

def campaign(life, route, data, seed, cycles):
    rng = random.Random(seed)
    table = guarded(bytes(64*32))
    table_shadow = bytearray(raw(table))
    files = [bytearray(rng.randbytes(29)), bytearray(rng.randbytes(41))]
    storage = [bytearray(v+b"Z"*(CAP-len(v))) for v in files]
    gen = [10001, 20001]
    cursor = [7, 11]
    sizes = [len(v) for v in files]
    def image(j):
        return STATE.pack(gen[j],sizes[j],cursor[j])+storage[j]
    states = [guarded(image(j)) for j in range(2)]
    counts = dict(install=0,close=0,read=0,write=0,stale=0,permission=0,closed=0,data_calls=0)
    def snap():
        return [v.raw for v in states]
    def transition(fd, old, op, oid, mode):
        before = bytes(table_shadow)
        struct.pack_into("<4Q",table_shadow,fd*32,old+1,oid,mode,0)
        call(life,Q.pack(fd,old,op,oid,mode),table,Q.pack(0,0,oid,old+1,mode),bytes(table_shadow),40)
        counts["install" if op==0 else "close"] += 1
        assert before != bytes(table_shadow)
    def resolve(fd,g,op,expected):
        reply=call(route,ROUTE.pack(fd,g,op),table,Q.pack(*expected),bytes(table_shadow),40)
        status,error,oid,cookie,mode=reply
        if error:return None
        assert status==0 and cookie==g and mode&(1<<op)
        return {701:0,702:1}[oid]
    def denied(fd,g,op,why):
        before=snap()
        assert resolve(fd,g,op,BAD) is None
        counts[why]+=1
        assert snap()==before
    with tempfile.TemporaryDirectory() as td:
        paths=[Path(td)/str(j) for j in range(2)]
        for path,v in zip(paths,files): path.write_bytes(v)
        refs=[os.open(p,os.O_RDWR) for p in paths]
        try:
            for i in range(cycles):
                j=i%2; mode=1+(i//2)%3
                fd=os.open(paths[j],{1:os.O_RDONLY,2:os.O_WRONLY,3:os.O_RDWR}[mode])
                try:
                    assert fd<64
                    if i==0: slot=fd
                    assert fd==slot
                    old=struct.unpack_from("<Q",table_shadow,fd*32)[0]
                    g=old+1
                    transition(fd,old,0,701+j,mode)
                    os.lseek(fd,cursor[j],os.SEEK_SET)
                    for op in (0,1):
                        denied(fd,old,op,"stale")
                        if i:
                            denied(fd,old-1,op,"stale")
                    for k in range(8):
                        op=k%2
                        off=rng.choice((0, min(sizes[j]+3,96),rng.randrange(97)))
                        n=rng.randrange(1,17)
                        payload=rng.randbytes(n)
                        before=snap()
                        if not mode & (1<<op):
                            denied(fd,g,op,"permission")
                            try:
                                os.pread(fd,n,off) if op==0 else os.pwrite(fd,payload,off)
                            except OSError as exc: assert exc.errno==errno.EBADF
                            else: raise AssertionError("Linux accepted denied mode")
                        else:
                            selected=resolve(fd,g,op,(0,0,701+j,g,mode))
                            assert selected==j
                            # Bind the returned object only after full reply equality.
                            # Data generation is independent from descriptor generation.
                            if op==0:
                                expected=os.pread(fd,n,off)
                                rep=DATA.pack(0,len(expected),cursor[j],gen[j])+expected
                                call(data,DATA.pack(7,gen[j],n,off),states[selected],rep,image(j),32+CAP)
                                counts["read"]+=1
                            else:
                                prior=gen[j]
                                moved=os.pwrite(fd,payload,off)
                                assert moved==n
                                if off>sizes[j]:
                                    storage[j][sizes[j]:off]=bytes(off-sizes[j])
                                storage[j][off:off+n]=payload
                                sizes[j]=max(sizes[j],off+n)
                                gen[j]+=1
                                rep=DATA.pack(0,n,cursor[j],gen[j])
                                call(data,DATA.pack(8,prior,n,off)+payload,states[selected],rep,image(j),32+CAP)
                                counts["write"]+=1
                            counts["data_calls"]+=1
                        assert states[1-j].raw==before[1-j]
                        assert os.lseek(fd,0,os.SEEK_CUR)==cursor[j]
                        for v in range(2):
                            assert os.fstat(refs[v]).st_size==sizes[v]
                            assert os.pread(refs[v],CAP,0)==storage[v][:sizes[v]]
                            assert states[v].raw==b"L"*7+image(v)+b"R"*11
                finally:
                    os.close(fd)
                transition(fd,g,1,0,0)
                for op in (0,1):
                    denied(fd,g,op,"closed")
                    denied(fd,g+1,op,"closed")
        finally:
            for fd in refs: os.close(fd)
    assert counts["data_calls"]==counts["read"]+counts["write"]
    return counts

def main():
    if sys.flags.optimize: raise RuntimeError("assertions required")
    compiler=Path(sys.argv[1]).resolve(); out=Path(sys.argv[2]).resolve(); out.mkdir()
    assert sha(compiler)=="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    src=Path(__file__).resolve().parents[1]/"src"
    names={"life":"vfs_fd_lifecycle.hepta","route":"vfs_fd_route.hepta","data":"vfs_ram_file_pwrite.hepta"}
    objects={k:build(compiler,src/v,out/(k+".so")) for k,v in names.items()}
    funcs={k:bind(out/(k+".so")) for k in names}
    rs=[campaign(funcs["life"],funcs["route"],funcs["data"],0xFD88+i,96) for i in range(4)]
    counts={k:sum(r[k] for r in rs) for k in rs[0]}
    mutants=[
        ("stale-route","route","compare.eq(ag,av)","compare.eq(av,av)"),
        ("stale-life","life","int.add.wrap(kv,one)","int.add.wrap(kv,kz0)"),
        ("write-offset","data","int.add.wrap(pk_off,pk_i)","int.add.wrap(pk_pos,pk_i)"),
    ]
    for name,which,old,new in mutants:
        source=(src/names[which]).read_text()
        assert source.count(old)==1
        source=source.replace(old,new)
        if name=="stale-life":
            source=source.replace('  next:u64 = int.add.wrap(kv,kz0)','  kz0:u64 = const() {"value":0}\n  next:u64 = int.add.wrap(kv,kz0)')
        path=out/(name+".hepta");path.write_text(source)
        objects[name]=build(compiler,path,out/(name+".so"))
        changed=dict(funcs);changed[which]=bind(out/(name+".so"))
        try: campaign(changed["life"],changed["route"],changed["data"],0xFD88,12)
        except AssertionError as exc:
            assert exc.args and isinstance(exc.args[0],tuple) and exc.args[0][0]=="native",exc
        else: raise AssertionError("undetected "+name)
        print("detected",name,flush=True)
    report=dict(compiler=sha(compiler),counts=counts,objects=objects,negative_controls=len(mutants),
                persistent_native_table=True,persistent_native_objects=True,serialized_only=True,
                guest_syscall=False,full_linux_acceptance="HOLD")
    (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True))

if __name__=="__main__":main()
