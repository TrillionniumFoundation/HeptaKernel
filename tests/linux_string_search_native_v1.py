#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded Linux generic NUL-aware searches and exact case comparison."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,extract,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_sized_strscpy_native_v1 import locked
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile

SOURCE=ROOT/"src/linux_string_search_v1.hepta"
BASE=ORIGINAL.parents[1]
CTYPE=BASE/"include/linux/ctype.h"
TABLE=BASE/"lib/ctype.c"
CTYPE_SHA="eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50"
CTYPE_BLOB="bc95aef2219cf43437acca25f190bdf50ee54c4c"
TABLE_SHA="1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59"
TABLE_BLOB="c819fe269eb2b6b60f9b70acf966307b50d45dc0"
OPS=("strnchr","strnchrnul","strncmp","strncasecmp")
EXPORTS=["native_linux_"+x+"_v1" for x in OPS]
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB)
    locked(TABLE,TABLE_SHA,TABLE_BLOB)
    defs=[]
    for name in OPS[:2]:
        a=raw.index("char *"+name+"(")
        b=raw.index("\n}",a)+2
        defs.append(raw[a:b])
    defs.extend(extract(raw,x) for x in OPS[2:])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <linux/ctype.h>\n"+"".join(
        "#define "+name+" original_"+name+"\n" for name in OPS)+"\n".join(defs)+"\n")
    shim=d/"linux"
    shim.mkdir()
    (shim/"compiler.h").write_text("/* No compiler annotation is needed by ctype.h. */\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[]
    reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,
            "-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(BASE/"include"),str(c),str(TABLE),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for name in OPS:
            fn=getattr(lib,"original_"+name)
            fn.argtypes=[P,C.c_size_t,C.c_int] if name in OPS[:2] else [P,P,C.c_size_t]
            fn.restype=P if name in OPS[:2] else C.c_int
            fns[name]=fn
        refs.append(fns)
        reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,d):
    raw=run(str(comp),input=source,env={"PATH":""})
    assert raw and raw==run(str(comp),input=source,env={"PATH":""})
    sec=elf_sections(raw)
    abi=sec[".hia.abi"][1]
    assert abi[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",abi,8)==(1,4,320)
    records=[]
    for i,name in enumerate(EXPORTS):
        at=32+i*320
        kind,length,arity,typ,effects=struct.unpack_from("<5Q",abi,at)
        assert (kind,arity,typ,effects)==(2,3,1,10)
        assert abi[at+168:at+168+length].decode()==name
        params=list(struct.unpack_from("<3Q",abi,at+40))
        assert params==([6,1,1] if i<2 else [6,6,1])
        records.append({"name":name,"parameters":params,"result":1,"effects":10})
    names=[]
    for off,info,_,ndx,_,size in struct.iter_unpack("<IBBHQQ",sec[".symtab"][1]):
        if info>>4==1:
            assert ndx and info&15==2 and size
            strings=sec[".strtab"][1]
            names.append(strings[off:strings.index(b"\0",off)].decode())
    assert sorted(names)==sorted(EXPORTS)
    obj=d/"search.o"
    obj.write_bytes(raw)
    so=d/"search.so"
    run("ld","-shared","-z","noexecstack",str(obj),"-o",str(so))
    assert not run("nm","-u",str(so)).strip()
    assert b"NEEDED" not in run("readelf","-Wd",str(so))
    lib=C.CDLL(str(so))
    fns={}
    for name,export in zip(OPS,EXPORTS):
        fn=getattr(lib,export)
        fn.argtypes=[P,U,U,U] if name in OPS[:2] else [P,U,P,U,U]
        fn.restype=U
        fns[name]=fn
    return fns,{"object_bytes":len(raw),"object_sha256":sha(raw),"shared_sha256":sha(so.read_bytes()),
                "duplicate_native_build_byte_identical":True,"abi":records}

def oracle(name,a,b,c,n):
    if name in OPS[:2]:
        for i,byte in enumerate(a[:n]):
            if byte==c&255:
                return i
            if byte==0:
                return i if name=="strnchrnul" else MASK
        return n if name=="strnchrnul" else MASK
    for x,y in zip(a[:n],b[:n]):
        if not x or not y:
            return ((x-y) if name=="strncasecmp" else (x>y)-(x<y))&MASK
        if name=="strncasecmp":
            # Independent Unicode Latin-1 lowercasing for single-byte
            # codepoints agrees with the original pinned table, including
            # the 0xd7 non-letter gap. No locale dependence.
            x=ord(chr(x).lower())
            y=ord(chr(y).lower())
        if x!=y:
            return ((x-y) if name=="strncasecmp" else (x>y)-(x<y))&MASK
    return 0

def check(fns,refs,name,a,b,c,n,end,pad):
    ga=Guard(a,end,pad)
    gb=Guard(b,not end,pad) if name in OPS[2:] else None
    try:
        if gb:
            code=fns[name](ga.pointer,len(a),gb.pointer,len(b),n)
            original=[r[name](ga.pointer,gb.pointer,n)&MASK for r in refs]
        else:
            code=fns[name](ga.pointer,len(a),n,c)
            original=[r[name](ga.pointer,n,C.c_int(c&0xffffffff).value) for r in refs]
            original=[v-ga.pointer if v else MASK for v in original]
        want=oracle(name,a,b,c,n)
        assert code==want and all(v==want for v in original),(
            name,a[:8].hex(),b[:8].hex(),c,n,code,original,want)
        return code
    finally:
        ga.close()
        if gb:gb.close()

def corpus():
    rng=random.Random(2431947)
    for a in range(256):
        for b in range(256):
            # Every byte pair, including NUL-as-character, signed high bytes,
            # case folding, raw NUL mismatch, and the Latin-1 gaps.
            aa=bytes([a])
            bb=bytes([b])
            for op in OPS[:2]:
                yield op,aa,b"",b,1,True,0
            for op in OPS[2:]:
                yield op,aa,bb,0,1,True,0
    for n in range(65):
        for z in range(n+1):
            aa=b"a"*z+(b"\0" if z<n else b"")+b"Z"*max(0,n-z-1)
            bb=b"A"*z+(b"\0" if z<n else b"")+b"Q"*max(0,n-z-1)
            for lim in sorted({0,z,min(z+1,n),n}):
                for op in OPS:
                    yield op,aa,bb,ord("Z")|(1<<32),lim,True,0
    for n in (127,128,129,255,256,257,4095,4096,4097,65535,65536):
        for op in OPS:
            yield op,b"\xc0"*(n-1)+b"\0",b"\xe0"*(n-1)+b"\1",0,n,True,0
            yield op,b"\xc0"*(n-1)+b"\0",b"\xe0"*(n-1)+b"\1",0,n,False,0
    for i in range(1000):
        size=rng.randrange(513)
        n=rng.randrange(size+1)
        a=rng.randbytes(size)
        b=a if i%3==0 else rng.randbytes(size)
        yield OPS[i%4],a,b,rng.getrandbits(64),n,bool(i%2),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=hbuild(comp,source,d)
        refs,creport,csha=cbuild(d)
        counts={x:0 for x in OPS}
        stream=hashlib.sha256()
        for row in corpus():
            val=check(fns,refs,*row)
            counts[row[0]]+=1
            stream.update(struct.pack("<Q",val))
        guard=Guard(b"",True)
        bad=0
        empty=0
        try:
            p=guard.base
            for n in (1,CAP,CAP+1,MASK):
                for op in OPS[:2]:
                    assert fns[op](p,0,n,0)==INVALID
                    bad+=1
                for op in OPS[2:]:
                    assert fns[op](p,0,p,n,n)==INVALID
                    assert fns[op](p,n,p,0,n)==INVALID
                    bad+=2
            for op in OPS:
                if op in OPS[:2]:
                    assert fns[op](p,CAP+1,CAP+1,0)==INVALID
                    assert fns[op](p,0,0,0)==(MASK if op=="strnchr" else 0)
                else:
                    assert fns[op](p,CAP+1,p,CAP+1,CAP+1)==INVALID
                    assert fns[op](p,0,p,0,0)==0
                bad+=1
                empty+=1
        finally:
            guard.close()
        # Compiled wrong Latin-1 fold: omit the accented upper ranges.
        needle=b"upper:bool = bool.or(ascii,latin)"
        assert source.count(needle)==1
        mutant=source.replace(needle,b"upper:bool = bool.and(ascii,latin)")
        neg=d/"negative"
        neg.mkdir()
        mf,mb=hbuild(comp,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        left=Guard(b"\xc0",True)
        right=Guard(b"\xe0",True)
        try:
            wrong=mf["strncasecmp"](left.pointer,1,right.pointer,1,1)
            want=oracle("strncasecmp",left.data,right.data,0,1)
            assert wrong!=want and all(r["strncasecmp"](left.pointer,right.pointer,1)&MASK==want for r in refs)
        finally:
            left.close()
            right.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD",
                "scope":"ordinary x86-64 generic length-bounded string search and compare",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "ctype_header_sha256":CTYPE_SHA,"ctype_table_sha256":TABLE_SHA,
                "original_function_extraction_sha256":csha,"original_references":creport,"build":build,
                "valid_rows_by_export":counts,"valid_rows":sum(counts.values()),
                "original_c_comparisons":sum(counts.values())*len(refs),"all_byte_pairs_each_export":65536,
                "invalid_guard_rows":bad,"zero_extent_inaccessible_pointer_rows":empty,
                "guard_pages_and_readonly_inputs":True,"result_stream_sha256":stream.hexdigest(),
                "compiled_mutant_rejected":True,"mutant_object_sha256":mb["object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
