#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary pinned Linux string helper functions using shared native providers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,elf_sections,extract,ROOT,ORIGINAL as STRING_ORIGINAL,ORIGINAL_SHA as STRING_SHA,ORIGINAL_BLOB as STRING_BLOB
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link,PROVIDER as MEMCMP,PROVIDER_SHA as MEMCMP_SHA,PROVIDER_OBJ_SHA as MEMCMP_OBJ
from linux_string_compare_native_v1 import LENGTH,LENGTH_SHA,LENGTH_OBJ
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE as CTYPE_BASE
import linux_ctype_native_v1 as ctype
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

BASE=ROOT/"tests/linux_reference/string_helpers_locked"
ORIGINAL=BASE/"lib/string_helpers.c"
HEADER=BASE/"include/linux/string_helpers.h"
ORIGINAL_SHA="674e41d0f69f197783bc6970fd887a52e2cd92ff7956ac6b2d0bb700c2969535"
ORIGINAL_BLOB="98d6ed0eaab7e9f3d54e420c404629a28b925bf4"
HEADER_SHA="a09fedc20fc8c61098d002fdcafa6a0b1989a40bce9ea3663ecea89ea5606cf4"
HEADER_BLOB="3fb88a1e989833ad5ea1a46858efa16e3971bf08"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SOURCE=ROOT/"src/linux_string_helpers_v1.hepta"
CTYPE_SOURCE_SHA="28ace1400a8368ceab07b4546f97afedafb250c0d5c0877a9002318d88cd6d84"
CTYPE_OBJ_SHA="76a8c632f5953ff506470e08af1b2096e4085a1118c34dd5baa9591f6186be8c"
OPS=("skip_spaces","strim","sysfs_streq","strreplace")
SPACE={9,10,11,12,13,32,160}
CAP=65536
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    locked(HEADER,HEADER_SHA,HEADER_BLOB)
    strings=locked(STRING_ORIGINAL,STRING_SHA,STRING_BLOB)
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB)
    defs=[extract(strings,"strlen")]
    for op in OPS:
        signature="bool " if op=="sysfs_streq" else "char *"
        at=raw.index(signature+op+"(");end=raw.index("\n}",at)+2
        defs.append(raw[at:end])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <stdbool.h>\n#include <linux/ctype.h>\n"+"".join(
        "#define "+op+" original_"+op+"\n" for op in ("strlen",*OPS))+"\n".join(defs))
    shim=d/"linux";shim.mkdir()
    (shim/"compiler.h").write_text("/* No annotations required. */\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(CTYPE_BASE/"include"),str(c),str(TABLE),"-o",str(so))
        lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op)
            f.argtypes=([P,P] if op=="sysfs_streq" else [P,C.c_char,C.c_char] if op=="strreplace" else [P])
            f.restype=C.c_bool if op=="sysfs_streq" else P
            fns[op]=f
        refs.append(fns);reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,length,table,memcmp,d,pins=True):
    raw=native(comp,source)
    providers=[native(comp,s) for s in (length,table,memcmp)]
    if pins:
        assert [sha(s) for s in (length,table,memcmp)]==[LENGTH_SHA,CTYPE_SOURCE_SHA,MEMCMP_SHA]
        assert [sha(o) for o in providers]==[LENGTH_OBJ,CTYPE_OBJ_SHA,MEMCMP_OBJ]
    for r in providers:elf_sections(r)
    caller=d/"caller.o";caller.write_bytes(raw);paths=[]
    for name,obj in zip(("length","ctype","memcmp"),providers):
        p=d/(name+".o");p.write_bytes(obj);paths.append(p)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),7)
    assert records==[
        {"kind":2,"name":"native_linux_skip_spaces_v1","parameters":[6],"result":1,"effects":10},
        {"kind":2,"name":"native_linux_strim_v1","parameters":[7],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_sysfs_streq_v1","parameters":[6,6],"result":1,"effects":10},
        {"kind":2,"name":"native_linux_strreplace_v1","parameters":[7,1,1],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_isspace_v1","parameters":[1],"result":1,"effects":8},
        {"kind":1,"name":"native_linux_memcmp_v1","parameters":[6,6,1],"result":1,"effects":10}]
    reloc=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",reloc)
    assert sorted(targets)==sorted(["native_linux_strlen_v1"]*5+["native_linux_isspace_v1"]*2+["native_linux_memcmp_v1"])
    assert len(re.findall(r"\bR_X86_64_\w+",reloc))==8
    if pins:
        for i,symbol in enumerate(("native_linux_strlen_v1","native_linux_isspace_v1","native_linux_memcmp_v1")):
            r=subprocess.run(["ld","-shared","--no-undefined",str(caller),*(str(p) for j,p in enumerate(paths) if i!=j),
                              "-o",str(d/"missing.so")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            assert r.returncode and symbol.encode() in r.stderr
    so=link(d,[caller,*paths],"helpers.so")
    lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1")
        f.argtypes={"skip_spaces":[P,U],"strim":[P,U],"sysfs_streq":[P,U,P,U],"strreplace":[P,U,U,U]}[op]
        f.restype=U;fns[op]=f
    return fns,{"caller_object_sha256":sha(raw),"caller_object_bytes":len(raw),"provider_object_sha256":[sha(r) for r in providers],
                "linked_sha256":sha(so.read_bytes()),"abi":records,"import_relocation_targets":targets,
                "linked_relocations":0,"duplicate_native_build_byte_identical":True}

def model(op,a,b,old,new):
    end=a[:CAP].find(b"\0")
    if end<0:return INVALID,a
    text=a[:end]
    if op=="skip_spaces":
        return next((i for i,x in enumerate(text) if x not in SPACE),end),a
    if op=="strim":
        finish=end
        while finish and text[finish-1] in SPACE:finish-=1
        start=next((i for i,x in enumerate(text[:finish]) if x not in SPACE),finish)
        return start,a[:finish]+b"\0"+a[finish+1:]
    if op=="strreplace":
        return 0,bytes(new&255 if x==old&255 else x for x in text)+a[end:]
    assert op=="sysfs_streq"
    b_end=b[:CAP].find(b"\0")
    if b_end<0:return INVALID,a
    other=b[:b_end]
    return int(text==other or text+b"\n"==other or text==other+b"\n"),a

def check(fns,refs,op,a,b,old,new,end,pad):
    mutable=op in ("strim","strreplace")
    ga=(WriteGuard if mutable else Guard)(a,end,pad)
    gb=Guard(b,not end,pad) if op=="sysfs_streq" else None
    try:
        rc,want=model(op,a,b,old,new);assert rc!=INVALID
        if op=="sysfs_streq":got=fns[op](ga.pointer,len(a),gb.pointer,len(b))
        elif op=="strreplace":got=fns[op](ga.pointer,len(a),old,new)
        else:got=fns[op](ga.pointer,len(a))
        assert got==rc,(op,a[:20],b[:20],old,new,got,rc)
        if mutable:ga.check(want)
        for ref in refs:
            if mutable:
                rd=WriteGuard(a,end,pad)
                try:
                    if op=="strreplace":
                        ret=ref[op](rd.pointer,bytes([old&255]),bytes([new&255]))
                    else:ret=ref[op](rd.pointer)
                    assert ret-rd.pointer==rc
                    rd.check(want)
                finally:rd.close()
            elif op=="sysfs_streq":
                assert int(ref[op](ga.pointer,gb.pointer))==rc
            else:
                assert ref[op](ga.pointer)-ga.pointer==rc
        return rc,want
    finally:
        ga.close()
        if gb:gb.close()

def corpus():
    for a in range(256):
        for b in range(256):
            aa=bytes([a,0]);bb=bytes([b,0])
            yield "sysfs_streq",aa,bb,0,0,True,0
            raw=bytes([a,b,a,0,0xff])
            yield "strreplace",raw,b"",a|(1<<32),b,True,0
            yield "strim",b" "+bytes([a,b])+b"\t\0z",b"",0,0,True,0
        yield "skip_spaces",b" \t"+bytes([a])+b"x\0",b"",0,0,True,0
    samples=(b"\0",b"\n\0",b"\n\n\0",b"a\0",b"a\n\0",b"a\n\n\0",b"\ta\0",b"\xa0\0",b"\xa0a\xa0\0")
    for a in samples:
        for b in samples:yield "sysfs_streq",a,b,0,0,True,0
        yield "strim",a,b"",0,0,True,0
        yield "skip_spaces",a,b"",0,0,True,0
    for n in (127,128,129,255,256,257,4095,4096,4097,65534,65535):
        raw=b" "*(n//2)+b"x"+b"\xa0"*max(0,n-n//2-1)+b"\0"
        for op in ("skip_spaces","strim","strreplace"):
            yield op,raw,b"",ord("x"),0,True,0
            yield op,raw,b"",ord(" "),ord("z"),False,0
        yield "sysfs_streq",b"a"*(n-1)+b"\n\0",b"a"*(n-1)+b"\0",0,0,True,0
    rng=random.Random(24122455)
    for i in range(1400):
        a=rng.randbytes(rng.randrange(513))+b"\0"+rng.randbytes(i%5)
        b=a if i%2==0 else rng.randbytes(rng.randrange(513))+b"\0"
        yield OPS[i%4],a,b,rng.getrandbits(64),rng.getrandbits(64),bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();length=LENGTH.read_bytes();table=ctype.SOURCE.read_bytes();memcmp=MEMCMP.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=hbuild(comp,source,length,table,memcmp,d)
        refs,reports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fns,refs,*row);counts[row[0]]+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        invalid=0
        good=Guard(b"a\0",True)
        try:
            for raw in (b"",b"abc",b"a"*CAP,b"a"*CAP+b"\0"):
                g=Guard(raw,True);dg=WriteGuard(raw,True)
                try:
                    assert fns["skip_spaces"](g.pointer,len(raw))==INVALID
                    assert fns["sysfs_streq"](g.pointer,len(raw),good.pointer,2)==INVALID
                    assert fns["sysfs_streq"](good.pointer,2,g.pointer,len(raw))==INVALID
                    assert fns["strim"](dg.pointer,len(raw))==INVALID
                    dg.check(raw)
                    assert fns["strreplace"](dg.pointer,len(raw),ord("a"),0)==INVALID
                    dg.check(raw);invalid+=5
                finally:g.close();dg.close()
        finally:good.close()
        # Wrong ctype data changes Latin-1 hard-space classification.
        data=ctype.data_table();word=int.from_bytes(data[160:168],"little")
        needle=f't20_21_word:u64 = const() {{"value":{word}}}'.encode()
        assert table.count(needle)==1
        wrong_table=table.replace(needle,f't20_21_word:u64 = const() {{"value":{word^32}}}'.encode())
        neg=d/"ctype-negative";neg.mkdir()
        mf,mb=hbuild(comp,source,length,wrong_table,memcmp,neg,False)
        assert mb["caller_object_sha256"]==build["caller_object_sha256"]
        assert mb["provider_object_sha256"][1]!=build["provider_object_sha256"][1]
        g=Guard(b"\xa0a\0",True)
        dg=WriteGuard(b"a\xa0\0",True)
        try:
            assert mf["skip_spaces"](g.pointer,3)==0 and fns["skip_spaces"](g.pointer,3)==1
            assert all(r["skip_spaces"](g.pointer)-g.pointer==1 for r in refs)
            assert mf["strim"](dg.pointer,3)==0
            assert C.string_at(dg.pointer,3)==dg.data
            dg.check(dg.data)
            assert model("strim",dg.data,b"",0,0)==(0,b"a\0\0")
        finally:g.close();dg.close()
        # Wrong memcmp provider returning equality for an unequal prefix
        # propagates through the unchanged actual sysfs_streq caller.
        needle2=b"result:u64 = int.sub.wrap(l_value,r_value)"
        assert memcmp.count(needle2)==1
        bad_cmp=memcmp.replace(needle2,b"result:u64 = int.sub.wrap(l_value,l_value)")
        neg2=d/"memcmp-negative";neg2.mkdir()
        mf2,nb=hbuild(comp,source,length,table,bad_cmp,neg2,False)
        assert nb["caller_object_sha256"]==build["caller_object_sha256"]
        assert nb["provider_object_sha256"][2]!=build["provider_object_sha256"][2]
        a=Guard(b"a\0",True);b=Guard(b"b\0",True)
        try:
            assert mf2["sysfs_streq"](a.pointer,2,b.pointer,2)==1
            assert all(not r["sysfs_streq"](a.pointer,b.pointer) for r in refs)
        finally:a.close();b.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary generic Linux skip_spaces/strim/sysfs_streq/strreplace",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "original_git_blob":ORIGINAL_BLOB,"header_sha256":HEADER_SHA,"provider_source_sha256":[sha(x) for x in (length,table,memcmp)],
                "original_function_extraction_sha256":csha,"original_references":reports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "all_ordered_byte_pairs_covered_for_three_exports":65536,"invalid_unchanged_or_refused_rows":invalid,
                "result_stream_sha256":stream.hexdigest(),"guard_pages_and_exact_destination_with_canaries":True,
                "missing_any_provider_link_rejected":True,"compiled_wrong_ctype_provider_rejected":True,
                "wrong_ctype_provider_sha256":mb["provider_object_sha256"][1],"compiled_wrong_memcmp_provider_rejected":True,
                "wrong_memcmp_provider_sha256":nb["provider_object_sha256"][2]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
