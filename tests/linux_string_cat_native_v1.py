#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary linked Linux strcat/strncat/strlcat with exact guarded output."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,extract,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link,PROVIDER,PROVIDER_SHA,PROVIDER_OBJ_SHA
from linux_string_compare_native_v1 import LENGTH,LENGTH_SHA,LENGTH_OBJ
from linux_string_copy_native_v1 import COPY,COPY_SHA,COPY_OBJ
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

SOURCE=ROOT/"src/linux_string_cat_v1.hepta"
OPS=("strcat","strncat","strlcat")
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    defs=[extract(raw,"strlen"),extract(raw,"strlcat")]
    for op in OPS[:2]:
        at=raw.index("char *"+op+"(")
        end=raw.index("\n}",at)+2
        defs.append(raw[at:end])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#define BUG_ON(x) do { if (x) __builtin_trap(); } while (0)\n"+"".join(
        "#define "+op+" original_"+op+"\n" for op in (*OPS,"strlen"))+"\n".join(defs))
    refs=[];reports=[]
    for opt in ("-O0","-O2"):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op)
            f.argtypes=[P,P] if op=="strcat" else [P,P,C.c_size_t]
            f.restype=C.c_size_t if op=="strlcat" else P
            fns[op]=f
        refs.append(fns)
        reports.append({"optimization":opt,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,l_source,n_source,copy_source,d,pins=True):
    raw=native(comp,source)
    providers=[native(comp,s) for s in (l_source,n_source,copy_source)]
    if pins:
        assert [sha(s) for s in (l_source,n_source,copy_source)]==[LENGTH_SHA,PROVIDER_SHA,COPY_SHA]
        assert [sha(o) for o in providers]==[LENGTH_OBJ,PROVIDER_OBJ_SHA,COPY_OBJ]
    for obj in providers:elf_sections(obj)
    caller=d/"caller.o"
    caller.write_bytes(raw)
    paths=[]
    for name,obj in zip(("length","bounded-length","copy"),providers):
        p=d/(name+".o");p.write_bytes(obj);paths.append(p)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),6)
    assert records==[
        {"kind":2,"name":"native_linux_strcat_v1","parameters":[7,6],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_strncat_v1","parameters":[7,6,1],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_strlcat_v1","parameters":[7,6,1],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_strnlen_v1","parameters":[6,1],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_memcpy_v1","parameters":[7,6,1],"result":1,"effects":14}]
    reloc=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",reloc)
    assert sorted(targets)==sorted(["native_linux_strlen_v1"]*2+["native_linux_strnlen_v1","native_linux_memcpy_v1"])
    assert len(re.findall(r"\bR_X86_64_\w+",reloc))==4
    if pins:
        for i,symbol in enumerate(("native_linux_strlen_v1","native_linux_strnlen_v1","native_linux_memcpy_v1")):
            result=subprocess.run(["ld","-shared","--no-undefined",str(caller),*(str(p) for j,p in enumerate(paths) if i!=j),
                                   "-o",str(d/"missing.so")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            assert result.returncode and symbol.encode() in result.stderr
    so=link(d,[caller,*paths],"cat-linked.so")
    lib=C.CDLL(str(so))
    fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1")
        f.argtypes=[P,U,P,U] if op=="strcat" else [P,U,P,U,U]
        f.restype=U
        fns[op]=f
    return fns,{"caller_object_bytes":len(raw),"caller_object_sha256":sha(raw),"provider_object_sha256":[sha(x) for x in providers],
                "linked_sha256":sha(so.read_bytes()),"abi":records,"import_relocation_targets":targets,
                "linked_relocations":0,"duplicate_native_build_byte_identical":True}

def model(op,output,source,count):
    if op=="strncat" and count==0:
        return 0,output
    if count>CAP:
        return INVALID,output
    d=output[:CAP].find(b"\0")
    if d<0:
        return INVALID,output
    if op=="strncat":
        s=source[:min(count,CAP)].find(b"\0")
        if s<0:
            if count>len(source):return INVALID,output
            s=count
    else:
        s=source[:CAP].find(b"\0")
        if s<0:return INVALID,output
    if op=="strlcat":
        if d>=count or count>len(output):return INVALID,output
        take=min(s,count-d-1)
        rc=d+s
    else:
        if d+s>=min(CAP,len(output)):return INVALID,output
        take=s
        rc=0
    return rc,output[:d]+source[:take]+b"\0"+output[d+take+1:]

def ncall(fns,op,dg,sg,count):
    if op=="strcat":
        return fns[op](dg.pointer,len(dg.data),sg.pointer,len(sg.data))
    return fns[op](dg.pointer,len(dg.data),sg.pointer,len(sg.data),count)

def check(fns,refs,op,output,source,count,end,pad):
    dg=WriteGuard(output,end,pad)
    sg=Guard(source,not end,pad)
    try:
        rc,want=model(op,output,source,count)
        assert rc!=INVALID
        assert ncall(fns,op,dg,sg,count)==rc
        dg.check(want)
        for ref in refs:
            rd=WriteGuard(output,end,pad)
            try:
                f=ref[op]
                result=f(rd.pointer,sg.pointer) if op=="strcat" else f(rd.pointer,sg.pointer,count)
                assert result==(rc if op=="strlcat" else rd.pointer)
                rd.check(want)
            finally:rd.close()
        return rc,want
    finally:
        dg.close();sg.close()

def corpus():
    rng=random.Random(2436124)
    for dl in range(17):
        for sl in range(17):
            for tail in (0,1,3):
                source=b"\x82"*sl+b"\0"+b"q"*tail
                output=b"\x81"*dl+b"\0"+b"x"*(sl+tail)
                yield "strcat",output,source,0,True,0
                for n in sorted({0,1,sl//2,sl,sl+1,sl+3}):
                    yield "strncat",output,source,n,True,0
                for n in sorted({dl+1,dl+1+sl//2,dl+1+sl,len(output)}):
                    yield "strlcat",output,source,n,True,0
                if sl:
                    yield "strncat",output,b"\x82"*sl,sl,True,0
    for dl,sl in ((0,0),(1,127),(127,1),(4095,4095),(4096,1),(65534,1),(0,65535)):
        output=b"a"*dl+b"\0"+b"x"*sl
        source=b"b"*sl+b"\0"
        yield "strcat",output,source,0,True,0
        yield "strncat",output,source,sl,True,0
        yield "strlcat",output,source,len(output),True,0
        yield "strlcat",output,source,dl+1,False,0
    for i in range(900):
        dl=rng.randrange(65)
        sl=rng.randrange(65)
        source=bytes(rng.randrange(1,256) for _ in range(sl))+b"\0"
        output=bytes(rng.randrange(1,256) for _ in range(dl))+b"\0"+rng.randbytes(sl+i%7)
        op=OPS[i%3]
        count=(rng.randrange(sl+5) if op=="strncat" else
               rng.randrange(dl+1,len(output)+1) if op=="strlcat" else 0)
        yield op,output,source,count,bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();length=LENGTH.read_bytes();bounded=PROVIDER.read_bytes();copy=COPY.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=hbuild(comp,source,length,bounded,copy,d)
        refs,reports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256()
        for row in corpus():
            rc,output=check(fns,refs,*row)
            counts[row[0]]+=1
            stream.update(struct.pack("<QQ",rc,len(output)))
            stream.update(output)
        guard=Guard(b"",True)
        try:
            p=guard.base
            assert fns["strncat"](p,0,p,0,0)==0
            assert all(r["strncat"](p,p,0)==p for r in refs)
        finally:guard.close()
        bad=0
        for op,out,src,count in (
            ("strcat",b"",b"a\0",0),("strcat",b"abc",b"a\0",0),
            ("strcat",b"a\0",b"b\0",0),("strcat",b"a\0x",b"b",0),
            ("strncat",b"a\0",b"b\0",1),("strncat",b"xx",b"b\0",1),
            ("strncat",b"a\0xx",b"b",2),("strncat",b"a\0xx",b"b\0",CAP+1),
            ("strlcat",b"a\0xx",b"b\0",1),("strlcat",b"a\0xx",b"b\0",0),
            ("strlcat",b"a\0xx",b"b\0",5),("strlcat",b"a\0xx",b"b",4),
            ("strlcat",b"xxxx",b"a\0",4),("strlcat",b"a\0xx",b"b\0",MASK),
            ("strcat",b"a"*65535+b"\0x",b"x\0",0)):
            sg=Guard(src,True);dg=WriteGuard(out,True)
            try:
                assert ncall(fns,op,dg,sg,count)==INVALID
                dg.check(out);bad+=1
            finally:dg.close();sg.close()
        # Caller still invokes the exact native provider: mutate that
        # provider to skip the copy, not the caller or terminator store.
        needle=b"  _ = buffer.copy(c_output,c_input,c_n)"
        assert copy.count(needle)==1
        bad_copy=copy.replace(needle,b"  zero_count:usize = const() {\"value\":0}\n  _ = buffer.copy(c_output,c_input,zero_count)")
        neg=d/"negative";neg.mkdir()
        mf,mb=hbuild(comp,source,length,bounded,bad_copy,neg,False)
        assert mb["caller_object_sha256"]==build["caller_object_sha256"]
        assert mb["provider_object_sha256"][2]!=build["provider_object_sha256"][2]
        dg=WriteGuard(b"a\0xx",True);sg=Guard(b"b\0",True)
        try:
            rc,want=model("strcat",dg.data,sg.data,0)
            assert ncall(mf,"strcat",dg,sg,0)==rc
            wrong=C.string_at(dg.pointer,len(dg.data))
            assert wrong!=want
            dg.check(wrong)
            for ref in refs:
                rd=WriteGuard(dg.data,True)
                try:
                    assert ref["strcat"](rd.pointer,sg.pointer)==rd.pointer
                    rd.check(want)
                finally:rd.close()
        finally:dg.close();sg.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary linked checked strcat/strncat/strlcat",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "provider_source_sha256":[sha(x) for x in (length,bounded,copy)],"original_function_extraction_sha256":csha,
                "original_references":reports,"build":build,"valid_rows_by_export":counts,"valid_rows":sum(counts.values()),
                "original_c_comparisons":sum(counts.values())*len(refs),"invalid_unchanged_rows":bad,
                "original_zero_count_no_access_rows":1,"result_stream_sha256":stream.hexdigest(),
                "guard_pages_and_exact_destination_with_canaries":True,"missing_any_provider_link_rejected":True,
                "compiled_wrong_copy_provider_rejected":True,"wrong_copy_provider_sha256":mb["provider_object_sha256"][2]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
