#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary linked Linux memcpy_and_pad and string helper inline profiles."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,elf_sections,extract,ROOT,ORIGINAL as STRING_ORIGINAL,ORIGINAL_SHA as STRING_SHA,ORIGINAL_BLOB as STRING_BLOB
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link,PROVIDER as READS,PROVIDER_SHA as READS_SHA,PROVIDER_OBJ_SHA as READS_OBJ
from linux_string_compare_native_v1 import LENGTH,LENGTH_SHA,LENGTH_OBJ
from linux_string_copy_native_v1 import COPY,COPY_SHA,COPY_OBJ
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE as CTYPE_BASE
from linux_string_helpers_native_v1 import ORIGINAL,HEADER,ORIGINAL_SHA,ORIGINAL_BLOB,HEADER_SHA,HEADER_BLOB,CTYPE_SOURCE_SHA,CTYPE_OBJ_SHA,COMPILER_SHA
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

SOURCE=ROOT/"src/linux_string_pad_case_v1.hepta"
OPS=("memcpy_and_pad","string_upper","string_lower","string_is_terminated")
CAP=65536
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    header=locked(HEADER,HEADER_SHA,HEADER_BLOB)
    strings=locked(STRING_ORIGINAL,STRING_SHA,STRING_BLOB)
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB)
    defs=[extract(strings,name) for name in ("memchr","memcpy","memset")]
    start=raw.index("void memcpy_and_pad(");end=raw.index("\n}",start)+2
    defs.append(raw[start:end])
    for name,kind in (("string_upper","void"),("string_lower","void"),("string_is_terminated","bool")):
        at=header.index("static inline "+kind+" "+name+"(");end=header.index("\n}",at)+2
        defs.append(header[at:end])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <stdbool.h>\n#include <linux/ctype.h>\n"+
                 "".join("#define "+op+" original_"+op+"\n" for op in ("memchr","memcpy","memset","memcpy_and_pad"))+
                 "\n".join(defs)+
                 "\nvoid original_string_upper(char *dst,const char *src) { string_upper(dst,src); }"
                 "\nvoid original_string_lower(char *dst,const char *src) { string_lower(dst,src); }"
                 "\nbool original_string_is_terminated(const char *src,int len) { return string_is_terminated(src,len); }\n")
    shim=d/"linux";shim.mkdir()
    (shim/"compiler.h").write_text("/* no annotations */\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(CTYPE_BASE/"include"),str(c),str(TABLE),"-o",str(so))
        lib=C.CDLL(str(so));fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op)
            f.argtypes={"memcpy_and_pad":[P,C.c_size_t,P,C.c_size_t,C.c_int],"string_upper":[P,P],
                        "string_lower":[P,P],"string_is_terminated":[P,C.c_int]}[op]
            f.restype=C.c_bool if op=="string_is_terminated" else None
            fns[op]=f
        refs.append(fns);reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,write,length,table,reads,d,pins=True):
    raw=native(comp,source);sources=(write,length,table,reads)
    providers=[native(comp,s) for s in sources]
    if pins:
        assert [sha(s) for s in sources]==[COPY_SHA,LENGTH_SHA,CTYPE_SOURCE_SHA,READS_SHA]
        assert [sha(o) for o in providers]==[COPY_OBJ,LENGTH_OBJ,CTYPE_OBJ_SHA,READS_OBJ]
    for r in providers:elf_sections(r)
    caller=d/"caller.o";caller.write_bytes(raw);paths=[]
    for name,obj in zip(("write","length","ctype","reads"),providers):
        p=d/(name+".o");p.write_bytes(obj);paths.append(p)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),10)
    assert records==[
        {"kind":2,"name":"native_linux_memcpy_and_pad_v1","parameters":[7,6,1,1],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_string_upper_v1","parameters":[7,6],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_string_lower_v1","parameters":[7,6],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_string_is_terminated_v1","parameters":[6,1],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_memcpy_v1","parameters":[7,6,1],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_memset_v1","parameters":[7,1,1],"result":1,"effects":12},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_toupper_v1","parameters":[1],"result":1,"effects":8},
        {"kind":1,"name":"native_linux_tolower_v1","parameters":[1],"result":1,"effects":8},
        {"kind":1,"name":"native_linux_memchr_v1","parameters":[6,1,1],"result":1,"effects":10}]
    text=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",text)
    assert sorted(targets)==sorted(["native_linux_"+n+"_v1" for n in ("memcpy","memset","strlen","toupper","tolower","memchr")])
    assert len(re.findall(r"\bR_X86_64_\w+",text))==6
    if pins:
        for i,symbol in enumerate(("native_linux_memcpy_v1","native_linux_strlen_v1","native_linux_toupper_v1","native_linux_memchr_v1")):
            r=subprocess.run(["ld","-shared","--no-undefined",str(caller),*(str(p) for j,p in enumerate(paths) if j!=i),
                              "-o",str(d/"missing.so")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            assert r.returncode and symbol.encode() in r.stderr
    so=link(d,[caller,*paths],"pad-case.so")
    lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1")
        f.argtypes={"memcpy_and_pad":[P,U,P,U,U,U],"string_upper":[P,U,P,U],"string_lower":[P,U,P,U],
                    "string_is_terminated":[P,U,U]}[op]
        f.restype=U;fns[op]=f
    return fns,{"caller_object_bytes":len(raw),"caller_object_sha256":sha(raw),"provider_object_sha256":[sha(r) for r in providers],
                "linked_sha256":sha(so.read_bytes()),"abi":records,"import_relocation_targets":targets,
                "linked_relocations":0,"duplicate_native_build_byte_identical":True}

def convert_byte(op,x):
    # Original Latin-1 classification includes lower 0xdf and 0xff;
    # uppercase conversion is the actual byte arithmetic, not Unicode.
    if op=="string_upper":
        lower=(97<=x<=122 or 223<=x<=246 or 248<=x<=255)
        return (x-32)&255 if lower else x
    upper=(65<=x<=90 or 192<=x<=214 or 216<=x<=222)
    return (x+32)&255 if upper else x

def model(op,src,old,count,pad):
    if op=="memcpy_and_pad":
        if len(old)>CAP:return INVALID,old
        take=min(len(old),count)
        if take>len(src):return INVALID,old
        return 0,src[:take]+bytes([pad&255])*(len(old)-take)
    if op=="string_is_terminated":
        n=count&0xffffffff
        if n>CAP or n>len(src):return INVALID,old
        return int(b"\0" in src[:n]),old
    z=src[:CAP].find(b"\0")
    if z<0 or z>=len(old):return INVALID,old
    prefix=bytes(convert_byte(op,x) for x in src[:z+1])
    return 0,prefix+old[z+1:]

def check(fns,refs,op,src,old,count,pad,end,padding):
    sg=Guard(src,not end,padding)
    dg=WriteGuard(old,end,padding) if op!="string_is_terminated" else None
    try:
        rc,want=model(op,src,old,count,pad);assert rc!=INVALID
        if op=="memcpy_and_pad":got=fns[op](dg.pointer,len(old),sg.pointer,len(src),count,pad)
        elif op=="string_is_terminated":got=fns[op](sg.pointer,len(src),count)
        else:got=fns[op](dg.pointer,len(old),sg.pointer,len(src))
        assert got==rc
        if dg:dg.check(want)
        for ref in refs:
            if op=="string_is_terminated":
                assert int(ref[op](sg.pointer,C.c_int(count&0xffffffff).value))==rc
            else:
                rd=WriteGuard(old,end,padding)
                try:
                    if op=="memcpy_and_pad":ref[op](rd.pointer,len(old),sg.pointer,count,C.c_int(pad&0xffffffff).value)
                    else:ref[op](rd.pointer,sg.pointer)
                    rd.check(want)
                finally:rd.close()
        return rc,want
    finally:
        sg.close()
        if dg:dg.close()

def corpus():
    for a in range(256):
        for b in range(256):
            src=bytes([a,b,0,0xff])
            for op in ("string_upper","string_lower"):
                yield op,src,b"\x91"*6,0,0,True,0
        for n in range(4):
            src=bytes([a,0,a])
            yield "string_is_terminated",src,b"",n|(1<<32),0,True,0
    rng=random.Random(2412258)
    for dest in range(33):
        for src_len in range(33):
            src=rng.randbytes(src_len)
            for count in sorted({0,src_len,min(src_len,dest),dest if dest<=src_len else src_len, MASK if dest<=src_len else src_len}):
                for pad in (0,1,0xff,0x1234):
                    yield "memcpy_and_pad",src,b"\x91"*dest,count,pad,True,0
    for length in (127,128,129,255,256,257,4095,4096,4097,65534,65535,65536):
        raw=b"a"*(length-1)+b"\0"
        for op in ("string_upper","string_lower"):
            yield op,raw,b"\x91"*length,0,0,True,0
        yield "string_is_terminated",raw,b"",length,0,True,0
        yield "string_is_terminated",raw,b"",length-1,0,True,0
        yield "memcpy_and_pad",raw,b"\x91"*length,MASK,255,True,0
        yield "memcpy_and_pad",raw,b"\x91"*length,length//2,0xaa,False,0
    for i in range(900):
        n=rng.randrange(513);raw=rng.randbytes(n)+b"\0"
        op=OPS[i%4]
        if op=="memcpy_and_pad":
            old=rng.randbytes(rng.randrange(513));count=rng.randrange(min(len(old),len(raw))+1)
        elif op=="string_is_terminated":
            old=b"";count=rng.randrange(len(raw)+1)
        else:old=rng.randbytes(len(raw)+i%5);count=0
        yield op,raw,old,count,rng.getrandbits(64),bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();write=COPY.read_bytes();length=LENGTH.read_bytes();table=ctype.SOURCE.read_bytes();reads=READS.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,source,write,length,table,reads,d)
        refs,reports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fns,refs,*row);counts[row[0]]+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        g=Guard(b"",True);dg=WriteGuard(b"\x91"*8,True)
        try:
            p=g.base
            assert fns["memcpy_and_pad"](p,0,p,0,MASK,0xff)==0
            assert fns["memcpy_and_pad"](dg.pointer,8,p,0,0,0x1234)==0
            dg.check(b"\x34"*8)
            for ref in refs:
                ref["memcpy_and_pad"](p,0,p,MASK,255)
                rd=WriteGuard(b"\x91"*8,True)
                try:
                    ref["memcpy_and_pad"](rd.pointer,8,p,0,0x1234)
                    rd.check(b"\x34"*8)
                finally:rd.close()
                assert not ref["string_is_terminated"](p,0)
            assert fns["string_is_terminated"](p,0,0)==0
        finally:g.close();dg.close()
        bad=0
        for op,src,old,count in (("memcpy_and_pad",b"a",b"\x91"*2,2),
                                 ("memcpy_and_pad",b"a",b"\x91"*(CAP+1),1),
                                 ("string_upper",b"abc",b"\x91"*4,0),
                                 ("string_lower",b"a\0",b"\x91",0),
                                 ("string_upper",b"",b"\x91",0),
                                 ("string_lower",b"a"*CAP+b"\0",b"\x91"*4,0),
                                 ("string_is_terminated",b"\0",b"",2),
                                 ("string_is_terminated",b"\0",b"",0xffffffff),
                                 ("string_is_terminated",b"\0",b"",CAP+1)):
            sg=Guard(src,True);dg=WriteGuard(old,True)
            try:
                if op=="memcpy_and_pad":got=fns[op](dg.pointer,len(old),sg.pointer,len(src),count,0)
                elif op=="string_is_terminated":got=fns[op](sg.pointer,len(src),count)
                else:got=fns[op](dg.pointer,len(old),sg.pointer,len(src))
                assert got==INVALID;dg.check(old);bad+=1
            finally:sg.close();dg.close()
        # Wrong actual memset provider produces incorrect padding despite
        # retaining the caller's byte-identical copy-prefix behavior.
        old=b"octet:u8 = int.cast(shifted)"
        assert write.count(old)==1
        bad_write=write.replace(old,b'octet:u8 = int.cast(s_byte)')
        neg=d/"write-negative";neg.mkdir();mf,mb=hbuild(comp,source,bad_write,length,table,reads,neg,False)
        assert mb["caller_object_sha256"]==build["caller_object_sha256"]
        assert mb["provider_object_sha256"][0]!=build["provider_object_sha256"][0]
        s=Guard(b"ab",True);out=WriteGuard(b"\x91"*5,True)
        try:
            assert mf["memcpy_and_pad"](out.pointer,5,s.pointer,2,2,0x7a)==0
            got=C.string_at(out.pointer,5);assert got==b"ab\0\0\0" and got!=b"abzzz"
            out.check(got)
            for ref in refs:
                rd=WriteGuard(out.data,True)
                try:ref["memcpy_and_pad"](rd.pointer,5,s.pointer,2,0x7a);rd.check(b"abzzz")
                finally:rd.close()
        finally:s.close();out.close()
        # Wrong actual memchr provider falsely rejects a terminated input.
        needle=b"hit:bool = bool.or(forward_hit,inverse_hit)"
        assert reads.count(needle)==1
        bad_reads=reads.replace(needle,b"hit:bool = bool.and(forward_hit,inverse_hit)")
        neg2=d/"reads-negative";neg2.mkdir();mf2,mb2=hbuild(comp,source,write,length,table,bad_reads,neg2,False)
        assert mb2["caller_object_sha256"]==build["caller_object_sha256"]
        assert mb2["provider_object_sha256"][3]!=build["provider_object_sha256"][3]
        g=Guard(b"a\0",True)
        try:
            assert mf2["string_is_terminated"](g.pointer,2,2)==0
            assert all(r["string_is_terminated"](g.pointer,2) for r in refs)
        finally:g.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary Linux memcpy_and_pad and header inline upper/lower/termination",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "header_sha256":HEADER_SHA,"original_function_extraction_sha256":csha,"original_references":reports,
                "provider_source_sha256":[sha(x) for x in (write,length,table,reads)],"build":build,"valid_rows_by_export":counts,
                "valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "all_ordered_byte_pairs_per_case_copy":65536,"invalid_unchanged_rows":bad,"original_no_access_rows":3,
                "guard_pages_and_exact_destination_with_canaries":True,"result_stream_sha256":stream.hexdigest(),
                "missing_any_provider_link_rejected":True,"compiled_wrong_memset_provider_rejected":True,
                "wrong_memset_provider_sha256":mb["provider_object_sha256"][0],"compiled_wrong_memchr_provider_rejected":True,
                "wrong_memchr_provider_sha256":mb2["provider_object_sha256"][3]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
