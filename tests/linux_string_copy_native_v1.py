#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native linked strcpy/stpcpy with exact original C comparisons."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
from linux_string_compare_native_v1 import LENGTH,LENGTH_SHA,LENGTH_OBJ
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

SOURCE=ROOT/"src/linux_string_copy_v1.hepta"
COPY=ROOT/"src/linux_string_write_v1.hepta"
COPY_SHA="b5c26211525df553f343f7e983e990dd3c5d9aa418996efa469238f7f226379a"
COPY_OBJ="7745d8615ddb1c0885b0686f6bc24823cc1e6e61c2e6f95c633085c2202e2410"
OPS=("strcpy","stpcpy")
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    defs=[]
    for op in OPS:
        m=re.search(r"^char \*"+op+r"\([^\n]*\)\n\{",raw,re.M)
        assert m
        at=m.start()
        end=raw.index("\n}",at)+2
        defs.append(raw[at:end])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n"+"".join("#define "+op+" original_"+op+"\n" for op in OPS)+"\n".join(defs))
    refs=[];reports=[]
    for opt in ("-O0","-O2"):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op)
            f.argtypes=[P,P]
            f.restype=P
            fns[op]=f
        refs.append(fns)
        reports.append({"optimization":opt,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,l_source,copy_source,d,pins=True):
    raw=native(comp,source)
    lraw=native(comp,l_source)
    craw=native(comp,copy_source)
    if pins:
        assert sha(l_source)==LENGTH_SHA and sha(lraw)==LENGTH_OBJ
        assert sha(copy_source)==COPY_SHA and sha(craw)==COPY_OBJ
    elf_sections(lraw);elf_sections(craw)
    caller=d/"caller.o";lp=d/"length.o";cp=d/"copy.o"
    caller.write_bytes(raw);lp.write_bytes(lraw);cp.write_bytes(craw)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),4)
    assert records==[
        {"kind":2,"name":"native_linux_strcpy_v1","parameters":[7,6],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_stpcpy_v1","parameters":[7,6],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_memcpy_v1","parameters":[7,6,1],"result":1,"effects":14}]
    reloc=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",reloc)
    assert sorted(targets)==["native_linux_memcpy_v1","native_linux_strlen_v1"]
    assert len(re.findall(r"\bR_X86_64_\w+",reloc))==2
    if pins:
        for symbol,partial in (("native_linux_strlen_v1",cp),("native_linux_memcpy_v1",lp)):
            r=subprocess.run(["ld","-shared","--no-undefined",str(caller),str(partial),"-o",str(d/"missing.so")],
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            assert r.returncode and symbol.encode() in r.stderr
    so=link(d,[caller,lp,cp],"copy-linked.so")
    lib=C.CDLL(str(so))
    fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1")
        f.argtypes=[P,U,P,U]
        f.restype=U
        fns[op]=f
    return fns,{"caller_object_sha256":sha(raw),"caller_object_bytes":len(raw),
                "length_provider_object_sha256":sha(lraw),"copy_provider_object_sha256":sha(craw),
                "linked_sha256":sha(so.read_bytes()),"abi":records,"import_relocation_targets":targets,
                "linked_relocations":0,"duplicate_native_build_byte_identical":True}

def model(op,source,old):
    z=source[:CAP].find(b"\0")
    if z<0 or z+1>len(old):
        return INVALID,old
    return z if op=="stpcpy" else 0,source[:z+1]+old[z+1:]

def check(fns,refs,op,source,old,end,pad):
    sg=Guard(source,not end,pad)
    dg=WriteGuard(old,end,pad)
    try:
        code,want=model(op,source,old)
        assert code!=INVALID
        assert fns[op](dg.pointer,len(old),sg.pointer,len(source))==code
        dg.check(want)
        for ref in refs:
            rd=WriteGuard(old,end,pad)
            try:
                assert ref[op](rd.pointer,sg.pointer)==rd.pointer+code
                rd.check(want)
            finally:rd.close()
        return code,want
    finally:
        dg.close()
        sg.close()

def corpus():
    rng=random.Random(2426250)
    for a in range(256):
        for b in (0,1,0x7f,0x80,255):
            raw=bytes([a,b,0,0xaa])
            for op in OPS:
                yield op,raw,b"\xc4"*6,True,0
    for n in range(65):
        for tail in (0,1,7):
            raw=b"\x80"*n+b"\0"+rng.randbytes(tail)
            old=rng.randbytes(n+1+tail)
            for op in OPS:
                yield op,raw,old,True,0
                yield op,raw,old,False,0
    for n in (127,128,129,255,256,257,4095,4096,4097,65534,65535):
        raw=b"a"*n+b"\0"
        old=b"\x91"*len(raw)
        for op in OPS:
            yield op,raw,old,True,0
            yield op,raw,old,False,0
    for i in range(1000):
        n=rng.randrange(513)
        source=rng.randbytes(n)+b"\0"+rng.randbytes(i%7)
        old=rng.randbytes(n+1+i%7)
        yield OPS[i%2],source,old,bool(i%2),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    length=LENGTH.read_bytes()
    copy=COPY.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=hbuild(comp,src,length,copy,d)
        refs,reports,csha=cbuild(d)
        counts={op:0 for op in OPS}
        stream=hashlib.sha256()
        for row in corpus():
            rc,out=check(fns,refs,*row)
            counts[row[0]]+=1
            stream.update(struct.pack("<QQ",rc,len(out)))
            stream.update(out)
        invalid=0
        for op in OPS:
            for raw,extent in ((b"",4),(b"a",4),(b"a"*CAP,4),(b"a"*CAP+b"\0",4),(b"abc\0",3),(b"\0",0)):
                sg=Guard(raw,True)
                dg=WriteGuard(b"\xa5"*extent,True)
                try:
                    assert fns[op](dg.pointer,extent,sg.pointer,len(raw))==INVALID
                    dg.check(dg.data)
                    invalid+=1
                finally:
                    dg.close();sg.close()
        # The unchanged caller linked to a compiled provider that skips the
        # copy must produce wrong output even if its return offset is right.
        needle=b"  _ = buffer.copy(c_output,c_input,c_n)"
        assert copy.count(needle)==1
        bad_copy=copy.replace(needle,b"  zero_count:usize = const() {\"value\":0}\n  _ = buffer.copy(c_output,c_input,zero_count)")
        neg=d/"provider-negative";neg.mkdir()
        wrong,nb=hbuild(comp,src,length,bad_copy,neg,False)
        assert nb["caller_object_sha256"]==build["caller_object_sha256"]
        assert nb["copy_provider_object_sha256"]!=build["copy_provider_object_sha256"]
        sg=Guard(b"abc\0",True);dg=WriteGuard(b"\x91"*4,True)
        try:
            assert wrong["stpcpy"](dg.pointer,4,sg.pointer,4)==3
            want=model("stpcpy",sg.data,dg.data)[1]
            assert C.string_at(dg.pointer,4)==dg.data!=want
            dg.check(dg.data)
            for ref in refs:
                rd=WriteGuard(dg.data,True)
                try:
                    assert ref["stpcpy"](rd.pointer,sg.pointer)==rd.pointer+3
                    rd.check(want)
                finally:rd.close()
        finally:dg.close();sg.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary disjoint captured strcpy/stpcpy linked strlen + memcpy",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"length_provider_source_sha256":sha(length),
                "copy_provider_source_sha256":sha(copy),"original_sha256":ORIGINAL_SHA,"original_function_extraction_sha256":csha,
                "original_references":reports,"build":build,"valid_rows_by_export":counts,"valid_rows":sum(counts.values()),
                "original_c_comparisons":sum(counts.values())*len(refs),"invalid_unchanged_rows":invalid,
                "result_stream_sha256":stream.hexdigest(),"guard_pages_and_exact_destination_with_canaries":True,
                "missing_length_or_copy_provider_link_rejected":True,"compiled_wrong_copy_provider_rejected":True,
                "wrong_copy_provider_sha256":nb["copy_provider_object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
