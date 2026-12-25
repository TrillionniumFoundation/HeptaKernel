#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary pinned Linux UUID/GUID format validation and parsing."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,elf_sections,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE as CTYPE_BASE
from linux_hex_native_v1 import DIGIT,ORIGINAL as HEX_ORIGINAL,ORIGINAL_SHA as HEX_SHA,ORIGINAL_BLOB as HEX_BLOB,COMPILER_SHA
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

BASE=ROOT/"tests/linux_reference/uuid_locked"
ORIGINAL=BASE/"lib/uuid.c"
HEADER=BASE/"include/linux/uuid.h"
ORIGINAL_SHA="bcb3dce5754b705a10fafcb50c9d40ccc54e280e487beddeaa74a4aa1784d357"
ORIGINAL_BLOB="128a51f1879b6c5d7c1a3e86360a8c3091fc5dce"
HEADER_SHA="a7c5418fa73f15fc23a1c04a1580fbe48559a9394254c8b396ec2df6924e029e"
HEADER_BLOB="43d4a79b273d17ee7d4d5990ff358c4d53fa08ab"
SOURCE=ROOT/"src/linux_uuid_parse_v1.hepta"
DIGIT_SHA="59250e093a298c03830e03fc9413b7490fb45cd9640c61d34b8af8e4e4f6e41e"
DIGIT_OBJ="6b13509061fae9fb23b93eea81ae62398b471e311ac853acf5fad01f412f0183"
OPS=("uuid_is_valid","uuid_parse","guid_parse")
EINVALID=(-22)&MASK
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    locked(HEADER,HEADER_SHA,HEADER_BLOB)
    hexraw=locked(HEX_ORIGINAL,HEX_SHA,HEX_BLOB)
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB)
    locked(TABLE,TABLE_SHA,TABLE_BLOB)
    defs=[]
    for name,src,signature in (("hex_to_bin",hexraw,"int "),("uuid_is_valid",raw,"bool "),
                              ("__uuid_parse",raw,"static int "),("guid_parse",raw,"int "),("uuid_parse",raw,"int ")):
        at=src.index(signature+name+"(")
        end=src.index("\n}",at)+2
        defs.append(src[at:end])
    tables=[]
    for symbol in ("guid_index","uuid_index"):
        row=re.search(r"^const u8 "+symbol+r"\[16\] = \{[^\n]+\};",raw,re.M)
        assert row
        tables.append(row.group(0))
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n#include <errno.h>\n"+"".join(
        "#define "+name+" original_"+name+"\n" for name in ("hex_to_bin",*OPS))+
        "#include <linux/ctype.h>\n#include <linux/uuid.h>\n"+"\n".join(tables+defs))
    shim=d/"linux";shim.mkdir()
    (shim/"compiler.h").write_text("#define __must_check\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    (shim/"string.h").write_text("#include <string.h>\n#include <stdint.h>\n#include <stdbool.h>\ntypedef uint8_t u8;\ntypedef uint8_t __u8;\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(BASE/"include"),"-I"+str(CTYPE_BASE/"include"),str(c),str(TABLE),"-o",str(so))
        lib=C.CDLL(str(so))
        valid=lib.original_uuid_is_valid;valid.argtypes=[P];valid.restype=C.c_bool
        uuid=lib.original_uuid_parse;uuid.argtypes=[P,P];uuid.restype=C.c_int
        guid=lib.original_guid_parse;guid.argtypes=[P,P];guid.restype=C.c_int
        refs.append((valid,uuid,guid))
        reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,digit,d,pin=True):
    raw=native(comp,source);provider_raw=native(comp,digit)
    if pin:
        assert sha(digit)==DIGIT_SHA and sha(provider_raw)==DIGIT_OBJ
    elf_sections(provider_raw)
    caller=d/"caller.o";provider=d/"provider.o"
    caller.write_bytes(raw);provider.write_bytes(provider_raw)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),4)
    assert records==[
        {"kind":2,"name":"native_linux_uuid_is_valid_v1","parameters":[6],"result":1,"effects":10},
        {"kind":2,"name":"native_linux_uuid_parse_v1","parameters":[6,7],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_guid_parse_v1","parameters":[6,7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_hex_to_bin_v1","parameters":[1],"result":1,"effects":8}]
    reloc=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",reloc)
    assert targets==["native_linux_hex_to_bin_v1"]*3
    assert len(re.findall(r"\bR_X86_64_\w+",reloc))==3
    missing=subprocess.run(["ld","-shared","--no-undefined",str(caller),"-o",str(d/"missing.so")],
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    assert missing.returncode and b"native_linux_hex_to_bin_v1" in missing.stderr
    so=link(d,[caller,provider],"uuid-linked.so")
    lib=C.CDLL(str(so))
    valid=lib.native_linux_uuid_is_valid_v1;valid.argtypes=[P,U];valid.restype=U
    uuid=lib.native_linux_uuid_parse_v1;guid=lib.native_linux_guid_parse_v1
    uuid.argtypes=guid.argtypes=[P,U,P,U];uuid.restype=guid.restype=U
    return (valid,uuid,guid),{"caller_object_bytes":len(raw),"caller_object_sha256":sha(raw),
                            "digit_provider_object_sha256":sha(provider_raw),"linked_sha256":sha(so.read_bytes()),
                            "abi":records,"import_relocation_targets":targets,"linked_relocations":0,
                            "duplicate_native_build_byte_identical":True,"missing_provider_link_rejected":True}

def model(src,old=None,guid=False):
    if len(src)<36:return INVALID,old
    if old is not None and len(old)<16:return INVALID,old
    raw=src[:36]
    good=bool(re.fullmatch(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",raw))
    if old is None:return int(good),None
    if not good:return EINVALID,old
    decoded=bytes.fromhex(raw.decode().replace("-",""))
    if guid:decoded=decoded[0:4][::-1]+decoded[4:6][::-1]+decoded[6:8][::-1]+decoded[8:]
    return 0,decoded+old[16:]

def check(fns,refs,src,old,end,pad):
    source=Guard(src,end,pad)
    dg=WriteGuard(old,not end,pad)
    gg=WriteGuard(old,not end,pad)
    try:
        valid,_=model(src)
        ucode,uout=model(src,old,False)
        gcode,gout=model(src,old,True)
        assert valid!=INVALID and ucode!=INVALID and gcode!=INVALID
        assert fns[0](source.pointer,len(src))==valid
        assert fns[1](source.pointer,len(src),dg.pointer,len(old))==ucode
        assert fns[2](source.pointer,len(src),gg.pointer,len(old))==gcode
        dg.check(uout);gg.check(gout)
        for ref in refs:
            assert int(ref[0](source.pointer))==valid
            ru=WriteGuard(old,not end,pad);rg=WriteGuard(old,not end,pad)
            try:
                assert (ref[1](source.pointer,ru.pointer)&MASK)==ucode
                assert (ref[2](source.pointer,rg.pointer)&MASK)==gcode
                ru.check(uout);rg.check(gout)
            finally:ru.close();rg.close()
        return valid,ucode,uout,gcode,gout
    finally:source.close();dg.close();gg.close()

def corpus():
    canonical=b"01234567-89ab-cdef-0123-456789abcdef"
    assert len(canonical)==36
    for pos in range(36):
        for byte in range(256):
            raw=canonical[:pos]+bytes([byte])+canonical[pos+1:]
            yield raw,b"\x91"*21,True,0
    for s in (canonical,canonical.upper(),b"00000000-0000-0000-0000-000000000000",
              b"ffffffff-ffff-ffff-ffff-ffffffffffff",b"abcdefAB-ABcd-ef01-2345-6789ABcDef01"):
        for suffix in (b"",b"\0",b"\0ignored",b"bad-tail",b"\xff\x01"):
            for out_size in (16,17,32):
                yield s+suffix,b"\x6f"*out_size,True,0
                yield s+suffix,b"\x6f"*out_size,False,0
    rng=random.Random(2412257)
    for i in range(1200):
        # Deterministic synthetic test bytes only; no kernel RNG calls.
        value=rng.randbytes(16).hex()
        hextext=(value[:8]+"-"+value[8:12]+"-"+value[12:16]+"-"+value[16:20]+"-"+value[20:]).encode()
        if i%3==0:hextext=hextext.upper()
        if i%5==0:
            pos=rng.randrange(36)
            hextext=hextext[:pos]+bytes([rng.randrange(256)])+hextext[pos+1:]
        yield hextext+rng.randbytes(i%8),rng.randbytes(16+i%5),bool(i%2),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();digit=DIGIT.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=hbuild(comp,source,digit,d)
        refs,reports,csha=cbuild(d)
        rows=valid_rows=invalid_rows=0;stream=hashlib.sha256()
        for row in corpus():
            valid,ucode,uout,gcode,gout=check(fns,refs,*row)
            rows+=1
            if valid:valid_rows+=1
            else:invalid_rows+=1
            stream.update(struct.pack("<QQQ",valid,ucode,gcode)+uout+gout)
        invalid=0
        for length in (0,1,35):
            g=Guard(b"0"*length,True)
            dg=WriteGuard(b"\x91"*16,True)
            try:
                assert fns[0](g.pointer,length)==INVALID
                for f in fns[1:]:
                    assert f(g.pointer,length,dg.pointer,16)==INVALID
                    dg.check(dg.data);invalid+=1
                invalid+=1
            finally:g.close();dg.close()
        src=Guard(b"01234567-89ab-cdef-0123-456789abcdef",True)
        try:
            for extent in (0,1,15):
                dg=WriteGuard(b"\x91"*extent,True)
                try:
                    for f in fns[1:]:
                        assert f(src.pointer,36,dg.pointer,extent)==INVALID
                        dg.check(dg.data);invalid+=1
                finally:dg.close()
        finally:src.close()
        # Wrong digit provider changes lowercase validity; caller bytes
        # remain exact, and parse output must no longer match original C.
        needle=b'upper_mask:u64 = const() {"value":223}'
        assert digit.count(needle)==1
        bad_digit=digit.replace(needle,b'upper_mask:u64 = const() {"value":255}')
        neg=d/"provider-negative";neg.mkdir()
        mf,mb=hbuild(comp,source,bad_digit,neg,False)
        assert mb["caller_object_sha256"]==build["caller_object_sha256"]
        assert mb["digit_provider_object_sha256"]!=build["digit_provider_object_sha256"]
        src=Guard(b"01234567-89ab-cdef-0123-456789abcdef",True)
        dg=WriteGuard(b"\x91"*16,True)
        try:
            assert mf[0](src.pointer,36)==0
            assert mf[1](src.pointer,36,dg.pointer,16)==EINVALID
            dg.check(dg.data)
            assert all(r[0](src.pointer) for r in refs)
        finally:src.close();dg.close()
        # Wrong GUID index mapping must fail exact bytes while preserving
        # valid textual parsing and return code.
        needle2=b"d_dest:u64 = select(d_guid,d_guid_index,d_byte)"
        assert source.count(needle2)==1
        bad_src=source.replace(needle2,b"d_dest:u64 = select(d_guid,d_byte,d_byte)")
        neg2=d/"caller-negative";neg2.mkdir()
        mf2,mb2=hbuild(comp,bad_src,digit,neg2)
        assert mb2["caller_object_sha256"]!=build["caller_object_sha256"]
        src=Guard(b"01234567-89ab-cdef-0123-456789abcdef",True)
        dg=WriteGuard(b"\x91"*16,True)
        try:
            assert mf2[2](src.pointer,36,dg.pointer,16)==0
            code,want=model(src.data,dg.data,True)
            wrong=C.string_at(dg.pointer,16)
            assert code==0 and wrong==model(src.data,dg.data,False)[1] and wrong!=want
            dg.check(wrong)
            for r in refs:
                rd=WriteGuard(b"\x91"*16,True)
                try:
                    assert r[2](src.pointer,rd.pointer)==0;rd.check(want)
                finally:rd.close()
        finally:src.close();dg.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary pure Linux UUID/GUID textual validation/parse",
                "compiler_sha256":COMPILER_SHA,"source_sha256":sha(source),"digit_provider_source_sha256":sha(digit),
                "original_sha256":ORIGINAL_SHA,"original_git_blob":ORIGINAL_BLOB,"header_sha256":HEADER_SHA,
                "original_function_extraction_sha256":csha,"original_references":reports,"build":build,
                "text_rows":rows,"valid_uuid_rows":valid_rows,"invalid_uuid_text_rows":invalid_rows,
                "native_calls":rows*3,"original_c_comparisons":rows*3*len(refs),"all_position_byte_substitutions":36*256,
                "malformed_capture_invalid_rows":invalid,"invalid_text_output_unchanged":True,
                "guard_pages_and_exact_destination_with_canaries":True,"result_stream_sha256":stream.hexdigest(),
                "compiled_wrong_digit_provider_rejected":True,"wrong_digit_provider_sha256":mb["digit_provider_object_sha256"],
                "compiled_wrong_guid_index_rejected":True,"wrong_caller_sha256":mb2["caller_object_sha256"],
                "random_generator_and_kernel_calls_executed":False}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
