#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native composed Linux strcmp/strcasecmp with exact C differential."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,extract,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_sized_strscpy_native_v1 import locked
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE
from linux_string_move_native_v1 import native,abi_records,link
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

SOURCE=ROOT/"src/linux_string_compare_v1.hepta"
LENGTH=ROOT/"src/linux_string_cstr_v1.hepta"
BOUNDED=ROOT/"src/linux_string_search_v1.hepta"
LENGTH_SHA="99085c2e777190afdfa752592bde54adb2482c3e5f37865d05f7768db6bd7e6d"
LENGTH_OBJ="ee3c45f4f6d24f4d248e09c48d66595cd3c0f5a55d64219cc6db1751bcd71415"
BOUNDED_SHA="16e918f2c8087300f92362bbc5a71f74966452a256e59fdad646d9bf527cc8e5"
BOUNDED_OBJ="708d903814da98baa3979150bd20c5884cfea45a02caa54145eec77babf6fb3f"
OPS=("strcmp","strcasecmp")
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB)
    locked(TABLE,TABLE_SHA,TABLE_BLOB)
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <linux/ctype.h>\n"+"".join(
        "#define "+op+" original_"+op+"\n" for op in OPS)+"\n".join(extract(raw,op) for op in OPS))
    shim=d/"linux"
    shim.mkdir()
    (shim/"compiler.h").write_text("/* No compiler annotation is needed by ctype.h. */\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[]
    reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,
            "-fsigned-char" if signed else "-funsigned-char","-I"+str(d),"-I"+str(BASE/"include"),str(c),str(TABLE),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op)
            f.argtypes=[P,P]
            f.restype=C.c_int
            fns[op]=f
        refs.append(fns)
        reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,length,bounded,d,pins=True):
    raw=native(comp,source)
    lraw=native(comp,length)
    braw=native(comp,bounded)
    if pins:
        assert sha(length)==LENGTH_SHA and sha(lraw)==LENGTH_OBJ
        assert sha(bounded)==BOUNDED_SHA and sha(braw)==BOUNDED_OBJ
    for provider in (lraw,braw):elf_sections(provider)
    caller=d/"caller.o"
    lp=d/"length.o"
    bp=d/"bounded.o"
    caller.write_bytes(raw)
    lp.write_bytes(lraw)
    bp.write_bytes(braw)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),5)
    assert records==[
        {"kind":2,"name":"native_linux_strcmp_v1","parameters":[6,6],"result":1,"effects":10},
        {"kind":2,"name":"native_linux_strcasecmp_v1","parameters":[6,6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_strncmp_v1","parameters":[6,6,1],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_strncasecmp_v1","parameters":[6,6,1],"result":1,"effects":10}]
    reloc=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",reloc)
    assert sorted(targets)==sorted(["native_linux_strlen_v1"]*2+["native_linux_strncmp_v1","native_linux_strncasecmp_v1"])
    assert len(re.findall(r"\bR_X86_64_\w+",reloc))==4
    if pins:
        for missing,provider in (("native_linux_strlen_v1",bp),("native_linux_strncmp_v1",lp)):
            result=subprocess.run(["ld","-shared","--no-undefined",str(caller),str(provider),"-o",str(d/"missing.so")],
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            assert result.returncode and missing.encode() in result.stderr
    so=link(d,[caller,lp,bp],"compare.so")
    lib=C.CDLL(str(so))
    fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1")
        f.argtypes=[P,U,P,U]
        f.restype=U
        fns[op]=f
    return fns,{"caller_object_bytes":len(raw),"caller_object_sha256":sha(raw),
                "length_provider_object_sha256":sha(lraw),"bounded_provider_object_sha256":sha(braw),
                "linked_sha256":sha(so.read_bytes()),"abi":records,"import_relocation_targets":targets,
                "linked_relocations":0,"duplicate_native_build_byte_identical":True}

def model(op,a,b):
    az=a[:CAP].find(b"\0")
    bz=b[:CAP].find(b"\0")
    if az<0 or bz<0:
        return INVALID
    aa=a[:az+1]
    bb=b[:bz+1]
    for x,y in zip(aa,bb):
        if op=="strcasecmp":
            x=ord(chr(x).lower())
            y=ord(chr(y).lower())
        if x!=y:
            return ((x-y) if op=="strcasecmp" else (x>y)-(x<y))&MASK
        if not x:return 0
    raise AssertionError("terminated comparison must decide")

def check(fns,refs,op,a,b,end,pad):
    ga=Guard(a,end,pad)
    gb=Guard(b,not end,pad)
    try:
        got=fns[op](ga.pointer,len(a),gb.pointer,len(b))
        want=model(op,a,b)
        assert want!=INVALID
        values=[r[op](ga.pointer,gb.pointer)&MASK for r in refs]
        assert got==want and all(v==want for v in values),(op,a[:16].hex(),b[:16].hex(),got,values,want)
        return got
    finally:
        ga.close()
        gb.close()

def corpus():
    rng=random.Random(242440)
    for a in range(256):
        for b in range(256):
            for op in OPS:
                yield op,bytes([a,0,b]),bytes([b,0,a]),True,0
    for n in range(65):
        for m in (0,1,n,n+1):
            for op in OPS:
                yield op,b"a"*n+b"\0z",b"A"*m+b"\0q",True,0
                yield op,b"\xc0"*n+b"\0",b"\xe0"*m+b"\0",True,0
    for n in (127,128,129,255,256,257,4095,4096,4097,65534,65535):
        for op in OPS:
            yield op,b"A"*n+b"\0",b"a"*n+b"\0",True,0
            yield op,b"\xc0"*n+b"\0",b"\xe0"*(n-1)+b"\0",False,0
    for i in range(1200):
        a=rng.randbytes(rng.randrange(513))+b"\0"
        b=a if i%4==0 else rng.randbytes(rng.randrange(513))+b"\0"
        yield OPS[i%2],a,b,bool(i%2),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes()
    length=LENGTH.read_bytes()
    bounded=BOUNDED.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=hbuild(comp,source,length,bounded,d)
        refs,reports,csha=cbuild(d)
        counts={op:0 for op in OPS}
        stream=hashlib.sha256()
        for row in corpus():
            value=check(fns,refs,*row)
            counts[row[0]]+=1
            stream.update(struct.pack("<Q",value))
        bad=0
        good=Guard(b"a\0",True)
        try:
            for malformed in (b"",b"a",b"a"*CAP,b"a"*CAP+b"\0"):
                g=Guard(malformed,True)
                try:
                    for op in OPS:
                        assert fns[op](g.pointer,len(malformed),good.pointer,2)==INVALID
                        assert fns[op](good.pointer,2,g.pointer,len(malformed))==INVALID
                        bad+=2
                finally:g.close()
        finally:good.close()
        # Wrong linked casefold provider, unchanged actual caller bytes.
        old=b"upper:bool = bool.or(ascii,latin)"
        assert bounded.count(old)==1
        bad_bounded=bounded.replace(old,b"upper:bool = bool.and(ascii,latin)")
        neg=d/"provider-negative"
        neg.mkdir()
        wrong,n_build=hbuild(comp,source,length,bad_bounded,neg,False)
        assert n_build["caller_object_sha256"]==build["caller_object_sha256"]
        assert n_build["bounded_provider_object_sha256"]!=build["bounded_provider_object_sha256"]
        a=Guard(b"\xc0\0",True)
        b=Guard(b"\xe0\0",True)
        try:
            want=model("strcasecmp",a.data,b.data)
            assert want==0 and wrong["strcasecmp"](a.pointer,2,b.pointer,2)!=want
            assert all(r["strcasecmp"](a.pointer,b.pointer)==0 for r in refs)
        finally:
            a.close();b.close()
        # A separate caller mutant incorrectly uses the raw non-NUL byte
        # at the end instead of its lowercase value. Distinguish strcasecmp
        # from the original strncasecmp's raw NUL mismatch.
        term=b"t_result:u64 = int.sub.wrap(t_lfold,t_rfold)"
        assert source.count(term)==1
        bad_source=source.replace(term,b"t_result:u64 = int.sub.wrap(t_l,t_r)")
        neg2=d/"caller-negative"
        neg2.mkdir()
        wrong2,cb=hbuild(comp,bad_source,length,bounded,neg2)
        assert cb["caller_object_sha256"]!=build["caller_object_sha256"]
        a=Guard(b"\0",True)
        b=Guard(b"A\0",True)
        try:
            want=model("strcasecmp",a.data,b.data)
            assert want==(-97)&MASK and wrong2["strcasecmp"](a.pointer,1,b.pointer,2)==(-65)&MASK
            assert all((r["strcasecmp"](a.pointer,b.pointer)&MASK)==want for r in refs)
        finally:
            a.close();b.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD",
                "scope":"ordinary Linux linked strlen + strncmp/strncasecmp composition",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,
                "length_provider_source_sha256":sha(length),"bounded_provider_source_sha256":sha(bounded),
                "original_sha256":ORIGINAL_SHA,"original_function_extraction_sha256":csha,
                "original_references":reports,"build":build,"valid_rows_by_export":counts,
                "valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "all_byte_pairs_per_export":65536,"invalid_missing_nul_rows":bad,
                "result_stream_sha256":stream.hexdigest(),"guard_pages_and_readonly_inputs":True,
                "missing_length_or_compare_provider_link_rejected":True,
                "compiled_wrong_provider_rejected":True,"wrong_provider_sha256":n_build["bounded_provider_object_sha256"],
                "compiled_wrong_terminator_fold_rejected":True,"wrong_caller_sha256":cb["caller_object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
