#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary Linux string_unescape disjoint and single-buffer profiles."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,elf_sections,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
from linux_string_compare_native_v1 import LENGTH,LENGTH_SHA,LENGTH_OBJ
from linux_string_helpers_native_v1 import ORIGINAL,HEADER,ORIGINAL_SHA,ORIGINAL_BLOB,HEADER_SHA,HEADER_BLOB,CTYPE_SOURCE_SHA,CTYPE_OBJ_SHA,COMPILER_SHA
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE as CTYPE_BASE
from linux_hex_native_v1 import DIGIT,ORIGINAL as HEX_ORIGINAL,ORIGINAL_SHA as HEX_SHA,ORIGINAL_BLOB as HEX_BLOB
from linux_uuid_parse_native_v1 import DIGIT_SHA,DIGIT_OBJ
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

SOURCE=ROOT/"src/linux_string_unescape_v1.hepta"
CAP=65536
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    header=locked(HEADER,HEADER_SHA,HEADER_BLOB)
    hexdump=locked(HEX_ORIGINAL,HEX_SHA,HEX_BLOB)
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB)
    defs=[]
    for name,text,prefix in (
        ("hex_to_bin",hexdump,"int "),("unescape_space",raw,"static bool "),
        ("unescape_octal",raw,"static bool "),("unescape_hex",raw,"static bool "),
        ("unescape_special",raw,"static bool "),("string_unescape",raw,"int ")):
        at=text.index(prefix+name+"(");end=text.index("\n}",at)+2;defs.append(text[at:end])
    flags=[next(line for line in header.splitlines() if re.match(r"#define "+name+r"\s",line))
           for name in ("UNESCAPE_SPACE","UNESCAPE_OCTAL","UNESCAPE_HEX","UNESCAPE_SPECIAL")]
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n#include <linux/ctype.h>\n"
        +"typedef uint8_t u8;\n#define BIT(x) (1U << (x))\n#define hex_to_bin original_hex_to_bin\n"
        +"#define string_unescape original_string_unescape\n"+"\n".join(flags+defs))
    shim=d/"linux";shim.mkdir()
    (shim/"compiler.h").write_text("/* no annotations */\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(CTYPE_BASE/"include"),str(c),str(TABLE),"-o",str(so))
        lib=C.CDLL(str(so));f=lib.original_string_unescape
        f.argtypes=[P,P,C.c_size_t,C.c_uint32];f.restype=C.c_int
        refs.append(f);reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,length,table,digit,d,pins=True):
    raw=native(comp,source);sources=(length,table,digit)
    providers=[native(comp,s) for s in sources]
    if pins:
        assert [sha(s) for s in sources]==[LENGTH_SHA,CTYPE_SOURCE_SHA,DIGIT_SHA]
        assert [sha(o) for o in providers]==[LENGTH_OBJ,CTYPE_OBJ_SHA,DIGIT_OBJ]
    for r in providers:elf_sections(r)
    caller=d/"caller.o";caller.write_bytes(raw);paths=[]
    for name,obj in zip(("length","ctype","digit"),providers):
        p=d/(name+".o");p.write_bytes(obj);paths.append(p)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),5)
    assert records==[
        {"kind":2,"name":"native_linux_string_unescape_v1","parameters":[7,6,1,1],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_string_unescape_inplace_v1","parameters":[7,1,1],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_isodigit_v1","parameters":[1],"result":1,"effects":0},
        {"kind":1,"name":"native_linux_hex_to_bin_v1","parameters":[1],"result":1,"effects":8}]
    text=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",text)
    assert sorted(targets)==sorted(["native_linux_strlen_v1"]*2+["native_linux_isodigit_v1"]*2+["native_linux_hex_to_bin_v1"]*2)
    assert len(re.findall(r"\bR_X86_64_\w+",text))==6
    if pins:
        for i,symbol in enumerate(("native_linux_strlen_v1","native_linux_isodigit_v1","native_linux_hex_to_bin_v1")):
            r=subprocess.run(["ld","-shared","--no-undefined",str(caller),*(str(p) for j,p in enumerate(paths) if i!=j),
                              "-o",str(d/"missing.so")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            assert r.returncode and symbol.encode() in r.stderr
    so=link(d,[caller,*paths],"unescape.so")
    lib=C.CDLL(str(so));dis=lib.native_linux_string_unescape_v1;ip=lib.native_linux_string_unescape_inplace_v1
    dis.argtypes=[P,U,P,U,U,U];ip.argtypes=[P,U,U,U];dis.restype=ip.restype=U
    return (dis,ip),{"caller_object_bytes":len(raw),"caller_object_sha256":sha(raw),"provider_object_sha256":[sha(r) for r in providers],
                      "linked_sha256":sha(so.read_bytes()),"abi":records,"import_relocation_targets":targets,
                      "linked_relocations":0,"duplicate_native_build_byte_identical":True}

def model(src,old,size,flags):
    length=src[:CAP].find(b"\0")
    if length<0:return INVALID,old
    capacity=size if size else length+1
    if capacity>CAP or capacity>len(old):return INVALID,old
    # Simulate the original size variable, not a limit on output bytes:
    # slash recognition consumes an extra budget even for one decoded byte.
    budget=size if size else (1<<64)-1
    inp=src[:length]
    out=bytearray();i=0
    spaces={ord("n"):10,ord("r"):13,ord("t"):9,ord("v"):11,ord("f"):12}
    special={ord('"'):34,ord("\\"):92,ord("a"):7,ord("e"):27}
    while i<len(inp):
        budget-=1
        if budget==0:break
        if inp[i]==92 and i+1<len(inp) and budget>1:
            i+=1;budget-=1
            c=inp[i]
            if flags&1 and c in spaces:
                out.append(spaces[c]);i+=1;continue
            if flags&2 and 48<=c<=55:
                j=i+1
                # The third octal digit is only consumed if the first
                # two digits form a value below 32.
                if j<len(inp) and 48<=inp[j]<=55:j+=1
                if j-i==2 and j<len(inp) and 48<=inp[j]<=55 and int(inp[i:j],8)<32:j+=1
                out.append(int(inp[i:j],8));i=j;continue
            if flags&4 and c==ord("x") and i+1<len(inp):
                def digit(x):return x in b"0123456789abcdefABCDEF"
                if digit(inp[i+1]):
                    j=i+2
                    if j<len(inp) and digit(inp[j]):j+=1
                    out.append(int(inp[i+1:j],16));i=j;continue
            if flags&8 and c in special:
                out.append(special[c]);i+=1;continue
            out.append(92)
        out.append(inp[i]);i+=1
    return len(out),bytes(out)+b"\0"+old[len(out)+1:]

def check(fns,refs,src,old,size,flags,end,pad,inplace):
    if inplace:
        dg=WriteGuard(old,end,pad);sg=None
    else:
        dg=WriteGuard(old,end,pad);sg=Guard(src,not end,pad)
    try:
        rc,want=model(src,old,size,flags);assert rc!=INVALID
        if inplace:
            got=fns[1](dg.pointer,len(old),size,flags)
        else:
            got=fns[0](dg.pointer,len(old),sg.pointer,len(src),size,flags)
        assert got==rc,(src[:20],size,flags,got,rc,inplace)
        dg.check(want)
        for ref in refs:
            rd=WriteGuard(old,end,pad)
            try:
                ret=ref(rd.pointer if inplace else sg.pointer,rd.pointer,size,flags&0xffffffff)
                assert ret==rc
                rd.check(want)
            finally:rd.close()
        return rc,want
    finally:
        dg.close()
        if sg:sg.close()

def corpus():
    for byte in range(256):
        raw=bytes([92,byte,ord("z"),0])
        n=raw.index(0)+1
        for flags in range(16):
            for size in sorted({0,1,2,3,n,n+1}):
                for ip in (False,True):
                    extent=max(len(raw),size)
                    old=(raw+b"\x91"*(extent-len(raw))) if ip else b"\x91"*extent
                    yield old if ip else raw,old,size,flags,True,0,ip
    literals=(
        b"\\n",b"\\r",b"\\t",b"\\v",b"\\f",b"\\a",b"\\e",b'\\"',b"\\\\",
        b"\\0",b"\\00",b"\\000",b"\\377",b"\\400",b"\\777",b"\\1234",
        b"\\x",b"\\x0",b"\\x00",b"\\xA",b"\\xab",b"\\xfg",b"\\xg1",b"\\Xff",
        b"\\",b"\\q",b"\\nA",b"abc\\n\\377\\x00\\a\\q",
        b"\\000x\\0y",b"\\400\\777",b"\\n\\n\\n",b"\xa0\xff\\x80",b"")
    for data in literals:
        raw=data+b"\0"+b"tail"
        for flags in range(16):
            for size in range(len(data)+4):
                for ip in (False,True):
                    extent=max(len(raw),size)
                    old=(raw+b"\x91"*(extent-len(raw))) if ip else b"\x91"*extent
                    yield old if ip else raw,old,size,flags,False,1,ip
    for n in (127,128,129,255,256,257,4095,4096,4097,65534,65535):
        pattern=b"\\n\\377\\x00\\qabc"
        raw=(pattern*((n+len(pattern)-1)//len(pattern)))[:n]+b"\0"
        for size in (0,1,n//2,n+1):
            for ip in (False,True):
                old=raw if ip else b"\x91"*len(raw)
                yield raw,old,size,15,True,0,ip
    rng=random.Random(2426527)
    alphabet=b"\\nrx0aFe7q\xffx\t"
    for i in range(1200):
        data=bytes(rng.choice(alphabet) for _ in range(rng.randrange(65)))
        raw=data+b"\0"+rng.randbytes(i%5)
        size=rng.randrange(len(data)+3) if i%3 else 0
        flags=rng.getrandbits(32)
        ip=bool(i&1)
        extent=max(len(raw),size)
        old=(raw+b"\x91"*(extent-len(raw))) if ip else b"\x91"*extent
        yield old if ip else raw,old,size,flags,bool(i&2),i%8,ip

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();length=LENGTH.read_bytes();table=ctype.SOURCE.read_bytes();digit=DIGIT.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,source,length,table,digit,d);refs,reports,csha=cbuild(d)
        counts={"disjoint":0,"inplace":0};stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fns,refs,*row)
            counts["inplace" if row[-1] else "disjoint"]+=1;stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        bad=0
        for src,old,size,flags in ((b"",b"\x91"*4,0,15),(b"a",b"\x91"*4,0,15),
                                   (b"abc\0",b"\x91"*3,0,15),(b"abc\0",b"\x91"*3,4,15),
                                   (b"a\0",b"\x91"*2,MASK,15),(b"a"*CAP+b"\0",b"\x91"*4,1,15)):
            sg=Guard(src,True);dg=WriteGuard(old,True)
            try:
                assert fns[0](dg.pointer,len(old),sg.pointer,len(src),size,flags)==INVALID
                dg.check(old);bad+=1
            finally:sg.close();dg.close()
        for old,size in ((b"",0),(b"a",0),(b"a\0",3),(b"a\0",MASK),(b"a"*CAP+b"\0",1)):
            dg=WriteGuard(old,True)
            try:
                assert fns[1](dg.pointer,len(old),size,15)==INVALID
                dg.check(old);bad+=1
            finally:dg.close()
        # Wrong original budget decrement: recognized escape consumes two
        # units even though it writes one byte. Size 3 must not then emit A.
        old=b'r_token:u64 = call(r_value,r_zero,r_consumed,r_one,r_two)'
        assert source.count(old)==1
        bad_src=source.replace(old,b'r_token:u64 = call(r_value,r_zero,r_consumed,r_one,r_one)')
        neg=d/"budget-negative";neg.mkdir()
        mf,mb=hbuild(comp,bad_src,length,table,digit,neg)
        assert mb["caller_object_sha256"]!=build["caller_object_sha256"]
        sg=Guard(b"\\nA\0",True);dg=WriteGuard(b"\x91"*4,True)
        try:
            assert mf[0](dg.pointer,4,sg.pointer,4,3,1)==2
            wrong=C.string_at(dg.pointer,4);dg.check(wrong)
            assert wrong==b"\nA\0\x91" and model(sg.data,dg.data,3,1)==(1,b"\n\0\x91\x91")
            for ref in refs:
                rd=WriteGuard(dg.data,True)
                try:assert ref(sg.pointer,rd.pointer,3,1)==1;rd.check(b"\n\0\x91\x91")
                finally:rd.close()
        finally:sg.close();dg.close()
        # Wrong shared hex digit provider propagates into the actual decode
        # caller with its original byte-identical code.
        old2=b'upper_mask:u64 = const() {"value":223}'
        assert digit.count(old2)==1
        bad_digit=digit.replace(old2,b'upper_mask:u64 = const() {"value":255}')
        neg2=d/"digit-negative";neg2.mkdir()
        mf2,mb2=hbuild(comp,source,length,table,bad_digit,neg2,False)
        assert mb2["caller_object_sha256"]==build["caller_object_sha256"]
        assert mb2["provider_object_sha256"][2]!=build["provider_object_sha256"][2]
        sg=Guard(b"\\xa\0",True);dg=WriteGuard(b"\x91"*4,True)
        try:
            assert mf2[0](dg.pointer,4,sg.pointer,4,0,4)==3
            wrong=C.string_at(dg.pointer,4);dg.check(wrong)
            assert wrong==sg.data and model(sg.data,dg.data,0,4)==(1,b"\n\0\x91\x91")
        finally:sg.close();dg.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary Linux string_unescape disjoint and single-buffer inplace profiles",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "header_sha256":HEADER_SHA,"original_function_extraction_sha256":csha,
                "provider_source_sha256":[sha(x) for x in (length,table,digit)],"original_references":reports,"build":build,
                "valid_rows_by_profile":counts,"valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "all_flag_combinations":16,"all_first_escape_bytes":256,"invalid_unchanged_rows":bad,
                "result_stream_sha256":stream.hexdigest(),"guard_pages_and_exact_destination_with_canaries":True,
                "missing_any_provider_link_rejected":True,"compiled_wrong_budget_rejected":True,
                "wrong_budget_caller_sha256":mb["caller_object_sha256"],"compiled_wrong_digit_provider_rejected":True,
                "wrong_digit_provider_sha256":mb2["provider_object_sha256"][2]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
