#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary Linux string_escape_mem flags, dictionary, truncation."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,elf_sections,ROOT,ORIGINAL as STRING_ORIGINAL,ORIGINAL_SHA as STRING_SHA,ORIGINAL_BLOB as STRING_BLOB
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
from linux_string_compare_native_v1 import LENGTH,LENGTH_SHA,LENGTH_OBJ
from linux_string_helpers_native_v1 import ORIGINAL,HEADER,ORIGINAL_SHA,ORIGINAL_BLOB,HEADER_SHA,HEADER_BLOB,CTYPE_SOURCE_SHA,CTYPE_OBJ_SHA,COMPILER_SHA
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE as CTYPE_BASE
from linux_hex_native_v1 import ORIGINAL as HEX_ORIGINAL,ORIGINAL_SHA as HEX_SHA,ORIGINAL_BLOB as HEX_BLOB,HEADER as HEX_HEADER,HEADER_SHA as HEX_HEADER_SHA,HEADER_BLOB as HEX_HEADER_BLOB,BASE as HEX_BASE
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

SOURCE=ROOT/"src/linux_string_escape_v1.hepta"
CAP=65536
OUTCAP=4*CAP
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    header=locked(HEADER,HEADER_SHA,HEADER_BLOB)
    hexdump=locked(HEX_ORIGINAL,HEX_SHA,HEX_BLOB)
    locked(HEX_HEADER,HEX_HEADER_SHA,HEX_HEADER_BLOB)
    strings=locked(STRING_ORIGINAL,STRING_SHA,STRING_BLOB)
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB)
    defs=[]
    for name,text,prefix in (
        ("strchr",strings,"char *"),("escape_passthrough",raw,"static bool "),
        ("escape_space",raw,"static bool "),("escape_special",raw,"static bool "),
        ("escape_null",raw,"static bool "),("escape_octal",raw,"static bool "),
        ("escape_hex",raw,"static bool "),("string_escape_mem",raw,"int ")):
        at=text.index(prefix+name+"(");end=text.index("\n}",at)+2;defs.append(text[at:end])
    tables=[]
    for symbol in ("hex_asc","hex_asc_upper"):
        m=re.search(r"^const char "+symbol+r"\[\] = \"[^\"]+\";",hexdump,re.M)
        assert m;tables.append(m.group(0))
    flags=[next(line for line in header.splitlines() if re.match(r"#define "+name+r"\s",line))
           for name in ("ESCAPE_SPACE","ESCAPE_SPECIAL","ESCAPE_NULL","ESCAPE_OCTAL","ESCAPE_NP","ESCAPE_HEX","ESCAPE_NA","ESCAPE_NAP","ESCAPE_APPEND")]
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n#include <linux/ctype.h>\n"
        +"#define BIT(x) (1U << (x))\n#define strchr original_strchr\n#define string_escape_mem original_string_escape_mem\n"
        +"#define hex_asc original_hex_asc\n#define hex_asc_upper original_hex_asc_upper\n"
        +"#include <linux/hex.h>\n"+"\n".join(flags+tables+defs))
    shim=d/"linux";shim.mkdir()
    (shim/"compiler.h").write_text("/* no annotations */\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    (shim/"types.h").write_text("#include <stdint.h>\ntypedef uint8_t u8;\n#define __must_check\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(CTYPE_BASE/"include"),"-I"+str(HEX_BASE/"include"),str(c),str(TABLE),"-o",str(so))
        lib=C.CDLL(str(so));f=lib.original_string_escape_mem
        f.argtypes=[P,C.c_size_t,P,C.c_size_t,C.c_uint32,P];f.restype=C.c_int
        refs.append(f);reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,length,table,d,pins=True):
    raw=native(comp,source);providers=[native(comp,x) for x in (length,table)]
    if pins:assert [sha(x) for x in (length,table)]==[LENGTH_SHA,CTYPE_SOURCE_SHA] and [sha(x) for x in providers]==[LENGTH_OBJ,CTYPE_OBJ_SHA]
    for r in providers:elf_sections(r)
    caller=d/"caller.o";caller.write_bytes(raw);paths=[]
    for name,obj in zip(("length","ctype"),providers):
        p=d/(name+".o");p.write_bytes(obj);paths.append(p)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),5)
    assert records==[
        {"kind":2,"name":"native_linux_string_escape_mem_v1","parameters":[7,6,6],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_strchr_v1","parameters":[6,1],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_isascii_v1","parameters":[1],"result":1,"effects":0},
        {"kind":1,"name":"native_linux_isprint_v1","parameters":[1],"result":1,"effects":8}]
    text=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",text)
    assert sorted(targets)==sorted(["native_linux_"+n+"_v1" for n in ("strlen","strchr","isascii","isprint")])
    assert len(re.findall(r"\bR_X86_64_\w+",text))==4
    if pins:
        for i,symbol in enumerate(("native_linux_strlen_v1","native_linux_isprint_v1")):
            r=subprocess.run(["ld","-shared","--no-undefined",str(caller),str(paths[1-i]),"-o",str(d/"missing.so")],
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            assert r.returncode and symbol.encode() in r.stderr
    so=link(d,[caller,*paths],"escape.so")
    lib=C.CDLL(str(so));fn=lib.native_linux_string_escape_mem_v1
    fn.argtypes=[P,U,P,U,P,U];fn.restype=U
    return fn,{"caller_object_bytes":len(raw),"caller_object_sha256":sha(raw),"provider_object_sha256":[sha(r) for r in providers],
               "linked_sha256":sha(so.read_bytes()),"abi":records,"import_relocation_targets":targets,
               "linked_relocations":0,"duplicate_native_build_byte_identical":True}

def config(flags,dictionary):
    return (flags&MASK).to_bytes(8,"little")+(dictionary if dictionary is not None else b"")

def model(src,old,flags,dictionary):
    if len(src)>CAP or len(old)>OUTCAP:return INVALID,old
    if dictionary is None:dict_bytes=b""
    else:
        nul=dictionary[:4096].find(b"\0")
        if len(dictionary)>4096 or nul<0:return INVALID,old
        dict_bytes=dictionary[:nul]
    is_dict=bool(dict_bytes)
    append=bool(flags&256)
    printable=set(range(32,127))|set(range(160,256))
    space={10:110,13:114,9:116,11:118,12:102}
    special={92:92,7:97,27:101,34:34}
    out=bytearray()
    for byte in src:
        member=is_dict and (byte==0 or byte in dict_bytes)
        ascii_=byte<128
        print_=byte in printable
        if (is_dict and not append and not member) or (not (append and member) and
            ((flags&128 and ascii_ and print_) or (flags&16 and print_) or (flags&64 and ascii_))):
            out.append(byte)
        elif flags&1 and byte in space:out.extend((92,space[byte]))
        elif flags&2 and byte in special:out.extend((92,special[byte]))
        elif flags&4 and byte==0:out.extend(b"\\0")
        elif flags&8:out.extend(("\\%03o"%byte).encode())
        elif flags&32:out.extend(("\\x%02x"%byte).encode())
        else:out.append(byte)
    return len(out),bytes(out[:len(old)])+old[len(out):]

def check(fn,refs,src,old,flags,dictionary,end,pad):
    sg=Guard(src,not end,pad);dg=WriteGuard(old,end,pad)
    cg=Guard(config(flags,dictionary),not end,pad)
    only=Guard(dictionary,True) if dictionary is not None else None
    try:
        rc,want=model(src,old,flags,dictionary);assert rc!=INVALID
        got=fn(dg.pointer,len(old),sg.pointer,len(src),cg.pointer,len(cg.data))
        assert got==rc,(src[:8],len(old),flags,dictionary,got,rc)
        dg.check(want)
        for ref in refs:
            rd=WriteGuard(old,end,pad)
            try:
                actual=ref(sg.pointer,len(src),rd.pointer,len(old),flags&0xffffffff,only.pointer if only else None)
                assert actual==rc
                rd.check(want)
            finally:rd.close()
        return rc,want
    finally:
        dg.close();sg.close();cg.close()
        if only:only.close()

def corpus():
    # Exhaustive flags x all byte values with both null dictionary and an
    # actual nonempty dictionary whose NUL is always searchable by strchr.
    for flags in range(512):
        for byte in range(256):
            size=(flags+byte)%6
            yield bytes([byte]),b"\x91"*size,flags,None,True,0
            yield bytes([byte]),b"\x91"*size,flags,b"A\x80\x0a\0",True,0
    for flags in range(512):
        for dictionary in (b"\0",b"A\0",b"\xff\x00tail",b"\x0a\x20\\\0"):
            src=b"\x00Aa\xff\x80\xa0\x09\x0a\x1b\\\"z"
            for size in (0,1,2,3,4,8,64):
                yield src,b"\x91"*size,flags,dictionary,True,0
    rng=random.Random(2412259)
    for n in (127,128,129,255,256,257,4095,4096,4097,65535,65536):
        src=rng.randbytes(n)
        for flags in (0,15,32,47,128|32,256|16|8):
            for osz in (0,n,4*n):
                yield src,b"\x91"*osz,flags,None,True,0
    for i in range(1100):
        n=rng.randrange(513);src=rng.randbytes(n);dictionary=None if i%4==0 else rng.randbytes(i%17)+b"\0"
        flags=rng.getrandbits(64);old=b"\x91"*rng.randrange(4*n+1)
        yield src,old,flags,dictionary,bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();length=LENGTH.read_bytes();table=ctype.SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fn,build=hbuild(comp,source,length,table,d);refs,reports,csha=cbuild(d)
        count=truncated=complete=0;stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fn,refs,*row);count+=1
            if rc>len(row[1]):truncated+=1
            else:complete+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        invalid=0
        for src,old,cfg in ((b"a",b"\x91",b""),(b"a",b"\x91",b"\0"*7),
                            (b"a",b"\x91",config(8,b"a")),
                            (b"a",b"\x91",config(8,b"a"*4096)),
                            (b"a",b"\x91",config(8,b"\0"+b"a"*4096)),
                            (b"a"*(CAP+1),b"\x91",config(8,None)),
                            (b"a",b"\x91"*(OUTCAP+1),config(8,None))):
            sg=Guard(src,True);dg=WriteGuard(old,True);cg=Guard(cfg,True)
            try:
                assert fn(dg.pointer,len(old),sg.pointer,len(src),cg.pointer,len(cfg))==INVALID
                dg.check(old);invalid+=1
            finally:sg.close();dg.close();cg.close()
        # osz=0 and isz=0 must not touch inaccessible binary views.
        g=Guard(b"",True);cg=Guard(config(8,None),True)
        try:
            p=g.base
            assert fn(p,0,p,0,cg.pointer,len(cg.data))==0
            assert all(r(p,0,p,0,8,None)==0 for r in refs)
        finally:g.close();cg.close()
        # A provider wrong-printability bit affects the actual unchanged
        # caller's passthrough priority.
        data=ctype.data_table();word=int.from_bytes(data[64:72],"little")
        needle=f't8_9_word:u64 = const() {{"value":{word}}}'.encode()
        assert table.count(needle)==1
        bad_table=table.replace(needle,f't8_9_word:u64 = const() {{"value":{word^(1<<8)}}}'.encode())
        neg=d/"table-negative";neg.mkdir();mf,mb=hbuild(comp,source,length,bad_table,neg,False)
        assert mb["caller_object_sha256"]==build["caller_object_sha256"]
        assert mb["provider_object_sha256"][1]!=build["provider_object_sha256"][1]
        sg=Guard(b"A",True);dg=WriteGuard(b"\x91"*4,True);cg=Guard(config(16|8,None),True)
        try:
            assert mf(dg.pointer,4,sg.pointer,1,cg.pointer,len(cg.data))==4
            got=C.string_at(dg.pointer,4);dg.check(got)
            assert got==b"\\101" and model(sg.data,dg.data,16|8,None)==(1,b"A\x91\x91\x91")
            for ref in refs:
                rd=WriteGuard(dg.data,True)
                try:assert ref(sg.pointer,1,rd.pointer,4,16|8,None)==1;rd.check(b"A\x91\x91\x91")
                finally:rd.close()
        finally:sg.close();dg.close();cg.close()
        # OCTAL must precede HEX even when both flags are set.
        needle2=b"oc_enabled:bool = compare.ne(oc_bits,oc_zero)"
        assert source.count(needle2)==1
        bad_source=source.replace(needle2,b"oc_enabled:bool = compare.eq(oc_bits,oc_zero)")
        neg2=d/"priority-negative";neg2.mkdir();mf2,mb2=hbuild(comp,bad_source,length,table,neg2)
        assert mb2["caller_object_sha256"]!=build["caller_object_sha256"]
        sg=Guard(b"A",True);dg=WriteGuard(b"\x91"*4,True);cg=Guard(config(8|32,None),True)
        try:
            assert mf2(dg.pointer,4,sg.pointer,1,cg.pointer,len(cg.data))==4
            got=C.string_at(dg.pointer,4);dg.check(got)
            assert got==b"\\x41" and model(sg.data,dg.data,8|32,None)==(4,b"\\101")
        finally:sg.close();dg.close();cg.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary Linux string_escape_mem exact bounded output and would-be length",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,"header_sha256":HEADER_SHA,
                "original_function_extraction_sha256":csha,"provider_source_sha256":[sha(length),sha(table)],
                "original_references":reports,"build":build,"valid_rows":count,"original_c_comparisons":count*len(refs),
                "all_flag_combinations":512,"all_byte_values_per_flag_per_primary_dictionary":256,
                "truncated_rows":truncated,"complete_rows":complete,"invalid_unchanged_rows":invalid,
                "original_zero_no_access_rows":1,"result_stream_sha256":stream.hexdigest(),
                "guard_pages_and_exact_destination_with_canaries":True,"missing_any_provider_link_rejected":True,
                "compiled_wrong_ctype_provider_rejected":True,"wrong_ctype_provider_sha256":mb["provider_object_sha256"][1],
                "compiled_wrong_octal_priority_rejected":True,"wrong_priority_caller_sha256":mb2["caller_object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
