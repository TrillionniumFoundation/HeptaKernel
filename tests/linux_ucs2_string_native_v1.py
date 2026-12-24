#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ordinary UCS-2 semantics, including raw legacy surrogate encoding."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_unaligned_fixed_native_v1 as unaligned
import argparse,json,struct,hashlib,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_ucs2_string_v1.hepta";BASE=ROOT/"tests/linux_reference/ucs2_locked"
LOCK={"lib/ucs2_string.c":("c5d419a2a74aa4ba6bdc8b081da99d394acb5d165ba6704e2b5439a4e373a2a8","1f7dd4eb640a873e32fac47494cacc3a0823f579"),"include/linux/ucs2_string.h":("c11a10e60286a81238ec838635b1d48cc95bdd28d5c7dd6882d468cb9ae05537","c499ae809c7d991cca9e9ed652167f4d89e8e700")}
OPS=("strnlen","strlen","strsize","strscpy","strncmp","utf8size","as_utf8")
E2BIG=(-7)&MASK
def cbuild(d):
    for p,(s,b) in LOCK.items():locked(BASE/p,s,b)
    shim=d/"linux";shim.mkdir()
    (shim/"types.h").write_text("#include <stddef.h>\n#include <stdint.h>\n#include <sys/types.h>\ntypedef uint8_t u8; typedef uint16_t u16;\n")
    (shim/"stddef.h").write_text("#include <stddef.h>\n")
    (shim/"module.h").write_text("#include <limits.h>\n#include <errno.h>\n#if E2BIG != 7\n#error E2BIG wrong\n#endif\n#define WARN_ON_ONCE(x) (x)\n#define EXPORT_SYMBOL(x)\n#define MODULE_DESCRIPTION(x)\n#define MODULE_LICENSE(x)\n")
    refs=[];reports=[]
    for opt,ubsan in (("-O0",False),("-O2",False),("-O2",True)):
        so=d/f"ref{len(refs)}.so";flags=["-fsanitize=undefined","-fno-sanitize-recover=undefined"] if ubsan else []
        run("cc","-shared","-fPIC",opt,*flags,"-I"+str(d),"-I"+str(BASE/"include"),str(BASE/"lib/ucs2_string.c"),"-o",str(so))
        lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,"ucs2_"+op);f.argtypes=[P] if op in ("strlen","utf8size") else [P,U] if op in ("strnlen","strsize") else [P,P,U]
            f.restype=C.c_int64 if op=="strscpy" else C.c_int if op=="strncmp" else U;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports
def hbuild(comp,d,wrong=False):
    pins=json.loads((ROOT/"compatibility/native-linux-unaligned-fixed-v1-linux-source-lock.json").read_text())["native_modules"];pin=pins[0];source=SRC.read_bytes();provider=unaligned.SRC.read_bytes()
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(pin,source=provider)]
    needle=b'l_ord:u64 = select(l_big,l_reverse,l_i)';assert provider.count(needle)==1
    f,r=build_graph(comp,rows,d,27,8,{unaligned.SRC.stem:provider.replace(needle,b'l_ord:u64 = select(l_big,l_i,l_reverse)')} if wrong else None)
    return {op:f["native_linux_ucs2_"+op+"_v1"] for op in OPS},r
def pack(vals):return struct.pack("<"+str(len(vals))+"H",*vals)
def length(vals,limit=MASK):
    for i,x in enumerate(vals[:limit]):
        if x==0:return i
    return limit if limit<=len(vals) else INVALID
def enc(x):return chr(x).encode("utf-8","surrogatepass")
def utf_plan(vals,limit,budget):
    out=bytearray()
    for x in vals[:limit]:
        char=enc(x)
        if len(out)+len(char)>budget:break
        out.extend(char)
    return bytes(out)
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);args=p.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    rng=random.Random(24122499);counts={n:0 for n in OPS};stream=hashlib.sha256();zero=invalid=unaligned_rows=surrogate_rows=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport=cbuild(cd);f,hreport=hbuild(comp,gd)
        def note(op,result,data=b"",cvalid=True):
            nonlocal unaligned_rows
            if cvalid:counts[op]+=1
            else:unaligned_rows+=1
            stream.update(op.encode()+b"\0"+struct.pack("<Q",result&MASK)+data)
        def readrow(vals,op,limit=None,unaligned=False):
            data=pack(vals);g=Guard(data,True,1 if unaligned else 0)
            try:
                if op=="strlen":want=length(vals);got=f[op](g.pointer,len(data))
                elif op=="utf8size":want=sum(len(enc(x)) for x in vals[:length(vals)]);got=f[op](g.pointer,len(data))
                elif op=="strnlen":want=length(vals,limit);got=f[op](g.pointer,len(data),limit)
                else:want=2*length(vals,limit//2);got=f[op](g.pointer,len(data),limit)
                assert want!=INVALID and got==want
                if not unaligned:
                    assert g.pointer%2==0
                    for r in refs:
                        rc=r[op](g.pointer) if limit is None else r[op](g.pointer,limit);assert rc==want
                note(op,got,cvalid=not unaligned)
            finally:g.close()
        seed=(0,1,0x7f,0x80,0x7ff,0x800,0xd7ff,0xd800,0xdbff,0xdc00,0xdfff,0xe000,0xffff)
        for n in range(65):
            for stop in (0,n//2,n):
                vals=[seed[1+i%(len(seed)-1)] for i in range(n)];vals.insert(stop,0)
                for limit in (0,1,stop,stop+1,len(vals),MASK):readrow(vals,"strnlen",limit)
                for limit in (0,1,2,2*stop,2*stop+1,2*len(vals),MASK):readrow(vals,"strsize",limit)
                readrow(vals,"strlen");readrow(vals,"utf8size")
        for i in range(1000):
            n=rng.randrange(129);vals=[rng.randrange(1,65536) for _ in range(n)];vals.append(0)
            readrow(vals,"strnlen",rng.randrange(n+2));readrow(vals,"strsize",rng.randrange(2*n+3));readrow(vals,"strlen")
        for n in (0,1,127,32767):
            vals=[0x1234]*n+[0];readrow(vals,"strlen");readrow(vals,"strsize",MASK);readrow(vals,"utf8size")
        for op,limit in (("strnlen",2),("strsize",4),("strlen",None),("utf8size",None)):readrow([0x1234,0],op,limit,True)
        def copyrow(vals,count,extra=0,unaligned=False):
            units=length(vals,count)
            if count==0 or count>1073741823:want=E2BIG;need=0;new=b""
            else:
                assert units!=INVALID;need=units+1 if units<count else count
                truncated=units==count;want=E2BIG if truncated else units
                v=list(vals[:need]);v[-1]=0;new=pack(v)
            old=b"\x91"*(2*need+2*extra);after=new+old[len(new):];g=Guard(pack(vals),True,1 if unaligned else 0);b=WriteGuard(old,True,1 if unaligned else 0)
            try:
                got=f["strscpy"](b.pointer,len(old),g.pointer,len(g.data),count);assert got==want;b.check(after)
                if not unaligned:
                    assert not (g.pointer%2 or b.pointer%2)
                    for r in refs:
                        z=WriteGuard(old,True)
                        try:assert (r["strscpy"](z.pointer,g.pointer,count)&MASK)==want;z.check(after)
                        finally:z.close()
                note("strscpy",got,after,cvalid=not unaligned)
            finally:g.close();b.close()
        for n in range(65):
            vals=[seed[1+i%(len(seed)-1)] for i in range(n)]+[0]
            for count in (0,1,n//2,n,n+1,n+2,1000000,1073741824):copyrow(vals,count,1)
        for i in range(2000):
            n=rng.randrange(129);vals=[rng.randrange(1,65536) for _ in range(n)]+[0];copyrow(vals,rng.randrange(n+3))
        copyrow([0x1234,0],2,1,True)
        def cmprow(a,b,count,unaligned=False):
            want=0
            for x,y in zip(a[:count],b[:count]):
                if x!=y:want=MASK if x<y else 1;break
                if x==0:break
            ga=Guard(pack(a),True,1 if unaligned else 0);gb=Guard(pack(b),True,1 if unaligned else 0)
            try:
                got=f["strncmp"](ga.pointer,len(ga.data),gb.pointer,len(gb.data),count);assert got==want
                if not unaligned:
                    for r in refs:assert (r["strncmp"](ga.pointer,gb.pointer,count)&MASK)==want
                note("strncmp",got,cvalid=not unaligned)
            finally:ga.close();gb.close()
        for x in seed:
            for y in seed:
                for n in (0,1,2,MASK):cmprow([0x1234,x,0],[0x1234,y,0],n)
        for i in range(2000):
            n=rng.randrange(32);a=[rng.randrange(1,65536) for _ in range(n)]+[0];b=list(a);b[rng.randrange(len(b))]=rng.randrange(65536);b.append(0)
            cmprow(a,b,rng.randrange(n+2))
        cmprow([1,0],[256,0],2,True)
        def utfrow(vals,budget,unaligned=False):
            nonlocal surrogate_rows
            limit=length(vals,budget);assert limit!=INVALID
            result=utf_plan(vals,limit,budget);need=len(result)+(len(result)<budget);old=b"\x91"*(need+2);want=result+(b"\0" if len(result)<budget else b"")+old[need:]
            g=Guard(pack(vals),True,1 if unaligned else 0);out=WriteGuard(old,True)
            try:
                got=f["as_utf8"](out.pointer,len(old),g.pointer,len(g.data),budget);assert got==len(result),(vals[:15],budget,got,result);out.check(want)
                if not unaligned:
                    for r in refs:
                        z=WriteGuard(old,True)
                        try:assert r["as_utf8"](z.pointer,g.pointer,budget)==len(result);z.check(want)
                        finally:z.close()
                note("as_utf8",got,want,cvalid=not unaligned);surrogate_rows+=any(0xd800<=x<=0xdfff for x in vals[:limit])
            finally:g.close();out.close()
        # Exhaustive one-unit original byte conversion and size, including
        # all 2048 surrogate values without Unicode validity normalization.
        for x in range(65536):
            vals=[x,0];readrow(vals,"utf8size");utfrow(vals,4)
        for x in seed:
            for budget in (0,1,2,3,4,5,7,8,MASK):utfrow([x,0x80,0x800,0],budget)
        for i in range(2000):
            n=rng.randrange(129);vals=[rng.randrange(1,65536) for _ in range(n)]+[0];utfrow(vals,rng.randrange(3*n+3))
        utfrow([0xd800,0],4,True)
        dead=Guard(b"",True)
        try:
            for op in ("strnlen","strsize"):
                assert f[op](dead.base,0,0)==0
                for r in refs:assert r[op](dead.base,0)==0
                zero+=1
            assert f["strncmp"](dead.base,0,dead.base,0,0)==0
            for r in refs:assert r["strncmp"](dead.base,dead.base,0)==0
            zero+=1
            for count in (0,1073741824,MASK):
                assert f["strscpy"](dead.base,0,dead.base,0,count)==E2BIG
                for r in refs:assert (r["strscpy"](dead.base,dead.base,count)&MASK)==E2BIG
                zero+=1
            assert f["as_utf8"](dead.base,0,dead.base,0,0)==0
            for r in refs:assert r["as_utf8"](dead.base,dead.base,0)==0
            zero+=1
        finally:dead.close()
        g=Guard(pack([0x800]),True);out=WriteGuard(b"\x91"*4,True)
        try:
            assert f["strnlen"](g.pointer,2,2)==INVALID;invalid+=1
            assert f["strlen"](g.pointer,2)==INVALID;invalid+=1
            assert f["utf8size"](g.pointer,2)==INVALID;invalid+=1
            assert f["strsize"](g.pointer,2,4)==INVALID;invalid+=1
            assert f["strscpy"](out.pointer,4,g.pointer,2,2)==INVALID;out.check(out.data);invalid+=1
            # Original would first read two source units despite only 2
            # bytes of output budget; a missing second unit must reject.
            assert f["as_utf8"](out.pointer,4,g.pointer,2,2)==INVALID;out.check(out.data);invalid+=1
            assert f["strncmp"](g.pointer,2,g.pointer,2,2)==INVALID;invalid+=1
        finally:g.close();out.close()
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,True);g=Guard(pack([0x41,0]),True);b=Guard(pack([0x0100,0]),True)
        try:
            assert mf["utf8size"](g.pointer,4)==3 and f["utf8size"](g.pointer,4)==1
            assert mf["strncmp"](g.pointer,4,b.pointer,4,1)==1 and f["strncmp"](g.pointer,4,b.pointer,4,1)==MASK
        finally:g.close();b.close()
        assert hreport["modules"][0]["object_sha256"]==mreport["modules"][0]["object_sha256"]
    report={"status":"PASS","scope":"ordinary caller UCS-2 fixed unsigned 16-bit little-endian code units, original legacy byte conversion; no actual metadata/device","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(SRC.read_bytes()),"valid_aligned_original_rows_by_export":counts,"original_c_comparisons":3*(sum(counts.values())+zero),"native_unaligned_model_only_rows":unaligned_rows,"original_noaccess_rows":zero,"adapter_no_write_or_read_bound_refusals":invalid,"legacy_surrogate_rows":surrogate_rows,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"graph":hreport,"compiled_wrong_shared_endian_provider_negative":{"linked_sha256":mreport["linked_sha256"],"caller_object_unchanged":True},"full_linux":"HOLD","production_symbols_replaced":0}
    args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_aligned_original_rows_by_export","original_c_comparisons","native_unaligned_model_only_rows","legacy_surrogate_rows","original_noaccess_rows")}))
if __name__=="__main__":main()
