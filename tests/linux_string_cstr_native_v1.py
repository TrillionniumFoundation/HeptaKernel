#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native C-string length and first/last occurrence tests."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,extract,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_sized_strscpy_native_v1 import locked
import argparse
import hashlib
import json
import random
from pathlib import Path
import struct
import tempfile

SOURCE=ROOT/"src/linux_string_cstr_v1.hepta"
OPS=("strlen","strchr","strchrnul","strrchr")
EXPORTS=["native_linux_"+op+"_v1" for op in OPS]
assert __debug__

def build_c(d):
    text=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    defs=[extract(text,"strlen")]
    for op in OPS[1:]:
        start=text.index("char *"+op+"(")
        end=text.index("\n}",start)+2
        defs.append(text[start:end])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n"+"".join("#define "+op+" original_"+op+"\n" for op in OPS)+"\n".join(defs))
    refs=[]
    reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,
            "-fsigned-char" if signed else "-funsigned-char",str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op)
            f.argtypes=[P] if op=="strlen" else [P,C.c_int]
            f.restype=C.c_size_t if op=="strlen" else P
            fns[op]=f
        refs.append(fns)
        reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def build_hia(comp,src,d):
    raw=run(str(comp),input=src,env={"PATH":""})
    assert raw and raw==run(str(comp),input=src,env={"PATH":""})
    sec=elf_sections(raw)
    abi=sec[".hia.abi"][1]
    assert abi[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",abi,8)==(1,4,320)
    records=[]
    for i,name in enumerate(EXPORTS):
        at=32+i*320
        kind,length,arity,typ,effects=struct.unpack_from("<5Q",abi,at)
        assert (kind,arity,typ,effects)==(2,1 if i==0 else 2,1,10)
        assert abi[at+168:at+168+length].decode()==name
        params=list(struct.unpack_from("<"+"Q"*arity,abi,at+40))
        assert params==([6] if i==0 else [6,1])
        records.append({"name":name,"parameters":params,"result":1,"effects":10})
    strings=sec[".strtab"][1]
    names=[]
    for off,info,_,ndx,_,size in struct.iter_unpack("<IBBHQQ",sec[".symtab"][1]):
        if info>>4==1:
            assert ndx and info&15==2 and size
            names.append(strings[off:strings.index(b"\0",off)].decode())
    assert sorted(names)==sorted(EXPORTS)
    obj=d/"subject.o"
    obj.write_bytes(raw)
    so=d/"subject.so"
    run("ld","-shared","-z","noexecstack",str(obj),"-o",str(so))
    assert not run("nm","-u",str(so)).strip()
    assert b"NEEDED" not in run("readelf","-Wd",str(so))
    lib=C.CDLL(str(so))
    fns={}
    for op,name in zip(OPS,EXPORTS):
        f=getattr(lib,name)
        f.argtypes=[P,U] if op=="strlen" else [P,U,U]
        f.restype=U
        fns[op]=f
    return fns,{"object_bytes":len(raw),"object_sha256":sha(raw),"shared_sha256":sha(so.read_bytes()),
                "duplicate_native_build_byte_identical":True,"abi":records}

def model(op,data,character):
    end=data[:CAP].find(b"\0")
    if end==-1:
        return INVALID
    if op=="strlen":
        return end
    prefix=data[:end+1]
    target=bytes([character&255])
    found=prefix.rfind(target) if op=="strrchr" else prefix.find(target)
    if found>=0:
        return found
    return end if op=="strchrnul" else MASK

def check(fns,refs,op,data,c,end,pad):
    a=Guard(data,end,pad)
    try:
        if op=="strlen":
            code=fns[op](a.pointer,len(data))
            vals=[r[op](a.pointer) for r in refs]
        else:
            code=fns[op](a.pointer,len(data),c)
            vals=[r[op](a.pointer,C.c_int(c&0xffffffff).value) for r in refs]
            vals=[v-a.pointer if v else MASK for v in vals]
        want=model(op,data,c)
        assert want!=INVALID
        assert code==want and all(v==want for v in vals),(op,data[:8].hex(),c,code,vals,want)
        return code
    finally:
        a.close()

def corpus():
    rng=random.Random(2431250)
    for x in range(256):
        for y in range(256):
            raw=bytes([x,0,y])
            for op in OPS[1:]:
                yield op,raw,y|(1<<32),True,0
        yield "strlen",bytes([x,0,x]),0,True,0
    for n in range(65):
        for match in range(n+1):
            raw=b"b"*match+(b"a" if match<n else b"")+b"b"*max(0,n-match-1)+b"\0a"
            for op in OPS:
                for c in (ord("a"),0,ord("b")):
                    yield op,raw,c,True,0
    for n in (127,128,129,255,256,257,4095,4096,4097,65534,65535):
        raw=b"a"*(n-1)+b"b\0"
        for op in OPS:
            for c in (ord("a"),ord("b"),0,ord("c")):
                yield op,raw,c,True,0
                yield op,raw,c,False,0
    for i in range(1200):
        n=rng.randrange(513)
        raw=rng.randbytes(n)+b"\0"+rng.randbytes(i%7)
        yield OPS[i%4],raw,rng.getrandbits(64),bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=build_hia(comp,src,d)
        refs,creport,csha=build_c(d)
        counts={op:0 for op in OPS}
        stream=hashlib.sha256()
        for row in corpus():
            result=check(fns,refs,*row)
            counts[row[0]]+=1
            stream.update(struct.pack("<Q",result))
        bad=0
        for raw in (b"",b"a",b"a"*CAP,b"a"*CAP+b"\0"):
            g=Guard(raw,True)
            try:
                for op in OPS:
                    if op=="strlen":
                        assert fns[op](g.pointer,len(raw))==INVALID
                    else:
                        assert fns[op](g.pointer,len(raw),ord("a"))==INVALID
                    bad+=1
            finally:
                g.close()
        # Distinguish the wrong first-match implementation of strrchr from
        # the correct last occurrence using actual separately compiled code.
        needle=b"r_take_mode:bool = bool.or(r_unmatched,r_last)"
        assert src.count(needle)==1
        mutant=src.replace(needle,b"r_take_mode:bool = bool.or(r_unmatched,r_unmatched)")
        neg=d/"negative"
        neg.mkdir()
        mf,mb=build_hia(comp,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        g=Guard(b"aba\0",True)
        try:
            actual=mf["strrchr"](g.pointer,4,ord("a"))
            want=model("strrchr",g.data,ord("a"))
            assert actual==0 and want==2
            assert all(r["strrchr"](g.pointer,ord("a"))-g.pointer==want for r in refs)
        finally:
            g.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary generic bounded C-string read/search",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "original_function_extraction_sha256":csha,"original_references":creport,"build":build,
                "valid_rows_by_export":counts,"valid_rows":sum(counts.values()),"all_character_pairs_per_search":65536,
                "original_c_comparisons":sum(counts.values())*len(refs),"invalid_missing_nul_rows":bad,
                "guard_pages_and_readonly_inputs":True,"result_stream_sha256":stream.hexdigest(),
                "compiled_mutant_rejected":True,"mutant_object_sha256":mb["object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
