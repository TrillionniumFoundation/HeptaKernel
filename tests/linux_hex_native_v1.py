#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary byte-level generic Linux hex conversion with guarded output."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,elf_sections,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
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

COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
BASE=ROOT/"tests/linux_reference/hex_locked"
ORIGINAL=BASE/"lib/hexdump.c"
HEADER=BASE/"include/linux/hex.h"
ORIGINAL_SHA="8dc7763f4e57463bdd71dbc6c07dabc75c01ac42413c1ae09073794e859c7f2b"
ORIGINAL_BLOB="2e5cd8c24769d79d5efb86b43857f458697de127"
HEADER_SHA="b367b30dcb8c0e971110bc73ee1c06801d1059336646e626ce84d66f1f8f6774"
HEADER_BLOB="2618382e5b0c2d14e3222799375d0faf9301a806"
DIGIT=ROOT/"src/linux_hex_digit_v1.hepta"
BUFFER=ROOT/"src/linux_hex_buffer_v1.hepta"
EINVALID=(-22)&MASK
CAP=32768
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    locked(HEADER,HEADER_SHA,HEADER_BLOB)
    defs=[]
    for name in ("hex_to_bin","hex2bin","bin2hex"):
        m=re.search(r"^(?:int |char \*)"+name+r"\([^\n]*\)\n\{",raw,re.M)
        assert m
        at=m.start();end=raw.index("\n}",at)+2
        defs.append(raw[at:end])
    tables=[]
    for symbol in ("hex_asc","hex_asc_upper"):
        m=re.search(r"^const char "+symbol+r"\[\] = \"[^\"]+\";",raw,re.M)
        assert m
        tables.append(m.group(0))
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n#include <stdbool.h>\n#include <errno.h>\n#define unlikely(x) (x)\n"
        +"".join("#define "+op+" original_"+op+"\n" for op in ("hex_to_bin","hex2bin","bin2hex","hex_asc","hex_asc_upper"))
        +"#include <linux/hex.h>\n"+"\n".join(tables+defs)+"\n")
    shim=d/"linux";shim.mkdir()
    (shim/"types.h").write_text("#include <stdint.h>\ntypedef uint8_t u8;\n#define __must_check\n")
    refs=[];reports=[]
    for opt in ("-O0","-O2"):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-I"+str(d),"-I"+str(BASE/"include"),str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        digit=lib.original_hex_to_bin;digit.argtypes=[C.c_uint8];digit.restype=C.c_int
        dec=lib.original_hex2bin;dec.argtypes=[P,P,C.c_size_t];dec.restype=C.c_int
        enc=lib.original_bin2hex;enc.argtypes=[P,P,C.c_size_t];enc.restype=P
        refs.append((digit,dec,enc))
        reports.append({"optimization":opt,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,digit,buffer,d,pin=True):
    raw=native(comp,digit);caller_raw=native(comp,buffer)
    sec=elf_sections(raw)
    records=abi_records(sec[".hia.abi"][1],1)
    assert records==[{"kind":2,"name":"native_linux_hex_to_bin_v1","parameters":[1],"result":1,"effects":8}]
    provider=d/"digit.o";caller=d/"buffer.o"
    provider.write_bytes(raw);caller.write_bytes(caller_raw)
    ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"caller-abi-readback.o"))
    assert caller.read_bytes()==caller_raw
    crecords=abi_records(ap.read_bytes(),3)
    assert crecords==[
        {"kind":2,"name":"native_linux_hex2bin_v1","parameters":[7,6,1],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_bin2hex_v1","parameters":[7,6,1],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_hex_to_bin_v1","parameters":[1],"result":1,"effects":8}]
    reloc=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",reloc)
    assert targets==["native_linux_hex_to_bin_v1"]*2
    assert len(re.findall(r"\bR_X86_64_\w+",reloc))==2
    missing=subprocess.run(["ld","-shared","--no-undefined",str(caller),"-o",str(d/"missing.so")],
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    assert missing.returncode and b"native_linux_hex_to_bin_v1" in missing.stderr
    so=link(d,[caller,provider],"hex-linked.so")
    lib=C.CDLL(str(so))
    digit_fn=lib.native_linux_hex_to_bin_v1
    digit_fn.argtypes=[U];digit_fn.restype=U
    dec=lib.native_linux_hex2bin_v1;enc=lib.native_linux_bin2hex_v1
    dec.argtypes=enc.argtypes=[P,U,P,U,U];dec.restype=enc.restype=U
    # Exact machine-code conditional positions are inspected, but this is
    # not a timing or side-channel qualification. The two conditional
    # checks are the compiler's public constant shift safety checks.
    disasm=run("objdump","-d",str(provider)).decode()
    ins=[line.split("\t")[-1].strip() for line in disasm.splitlines() if "\t" in line and re.match(r"^\s*[0-9a-f]+:",line)]
    branches=[i for i,x in enumerate(ins) if re.match(r"j[a-z]+\s",x)]
    checks=[]
    if pin:
        assert len(branches)==2
        assert all(ins[i].startswith("jb ") or ins[i].startswith("jb     ") for i in branches)
        assert all(ins[i-1]=="cmp    $0x40,%rcx" and ins[i-2]=="mov    -0x60(%rbp),%rcx" for i in branches)
        assert ins.count("mov    %rax,-0x60(%rbp)")==1
        init=ins.index("mov    %rax,-0x60(%rbp)")
        # objdump may show continuation bytes as a distinct item; the
        # immediately preceding nonempty mnemonic still initializes 8.
        assert any(x=="movabs $0x8,%rax" for x in ins[max(0,init-3):init])
        checks=[{"instruction":"jb","source":"fixed constant shift count 8"} for _ in branches]
    return (digit_fn,dec,enc),{"digit_object_bytes":len(raw),"digit_object_sha256":sha(raw),"buffer_object_bytes":len(caller_raw),
                              "buffer_object_sha256":sha(caller_raw),"linked_sha256":sha(so.read_bytes()),
                              "digit_abi":records,"buffer_abi":crecords,"import_relocation_targets":targets,
                              "linked_relocations":0,"duplicate_native_build_byte_identical":True,
                              "digit_conditional_instruction_count":len(branches),"digit_constant_shift_checks":checks,
                              "missing_provider_link_rejected":True,"timing_side_channel_qualification":False}

def digit_model(value):
    byte=value&255
    if 48<=byte<=57:return byte-48
    if 65<=byte<=70:return byte-55
    if 97<=byte<=102:return byte-87
    return MASK

def dec_model(src,old,count):
    if count>CAP or len(src)<2*count or len(old)<count:return INVALID,old
    output=bytearray(old)
    for i in range(count):
        high=digit_model(src[2*i]);low=digit_model(src[2*i+1])
        if high==MASK or low==MASK:return EINVALID,bytes(output)
        output[i]=high*16+low
    return 0,bytes(output)

def enc_model(src,old,count):
    if count>CAP or len(src)<count or len(old)<2*count:return INVALID,old
    return count*2,src[:count].hex().encode()+old[2*count:]

def check_buffer(fn,refs,op,src,old,count,end,pad):
    sg=Guard(src,not end,pad);dg=WriteGuard(old,end,pad)
    try:
        rc,want=(dec_model if op=="hex2bin" else enc_model)(src,old,count)
        assert rc!=INVALID
        assert fn(dg.pointer,len(old),sg.pointer,len(src),count)==rc
        dg.check(want)
        for ref in refs:
            rd=WriteGuard(old,end,pad)
            try:
                if op=="hex2bin":actual=ref[1](rd.pointer,sg.pointer,count)&MASK
                else:actual=ref[2](rd.pointer,sg.pointer,count)-rd.pointer
                assert actual==rc
                rd.check(want)
            finally:rd.close()
        return rc,want
    finally:dg.close();sg.close()

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    digit=DIGIT.read_bytes();buffer=BUFFER.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=hbuild(comp,digit,buffer,d)
        refs,reports,csha=cbuild(d)
        counts={"hex_to_bin":0,"hex2bin":0,"bin2hex":0};partial=0
        stream=hashlib.sha256()
        def result(rc,out):
            stream.update(struct.pack("<QQ",rc,len(out)));stream.update(out)
        for x in range(256):
            for high in (0,1<<32,0xffffffffffffff00):
                raw=high|x
                value=fns[0](raw)
                want=digit_model(raw)
                assert value==want and all((r[0](x)&MASK)==want for r in refs)
                counts["hex_to_bin"]+=1;stream.update(struct.pack("<Q",value))
            for y in range(256):
                rc,out=check_buffer(fns[1],refs,"hex2bin",bytes([x,y]),b"\x91\x91",1,True,0)
                counts["hex2bin"]+=1;result(rc,out)
            rc,out=check_buffer(fns[2],refs,"bin2hex",bytes([x]),b"\x91"*3,1,True,0)
            counts["bin2hex"]+=1;result(rc,out)
        rng=random.Random(243629)
        for n in (0,1,7,8,9,15,16,17,63,64,65,4095,4096,4097,32767,32768):
            data=rng.randbytes(n)
            for end in (True,False):
                rc,out=check_buffer(fns[2],refs,"bin2hex",data,b"\x91"*(2*n+3),n,end,0)
                counts["bin2hex"]+=1;result(rc,out)
                enc=data.hex().encode()
                rc,out=check_buffer(fns[1],refs,"hex2bin",enc,b"\x91"*(n+3),n,end,0)
                counts["hex2bin"]+=1;result(rc,out)
                if n:
                    for pos in sorted({0,n//2,n-1}):
                        for side in (0,1):
                            broken=bytearray(enc);broken[2*pos+side]=ord("g")
                            rc,out=check_buffer(fns[1],refs,"hex2bin",bytes(broken),b"\x91"*(n+3),n,end,0)
                            assert rc==EINVALID and out[:pos]==data[:pos] and out[pos:]==b"\x91"*(n+3-pos)
                            counts["hex2bin"]+=1;partial+=1;result(rc,out)
        for i in range(1000):
            n=rng.randrange(257);src=rng.randbytes(n);enc=src.hex().encode()
            op="hex2bin" if i&1 else "bin2hex"
            raw=enc if op=="hex2bin" else src
            old=b"\xa7"*((n if op=="hex2bin" else n*2)+i%8)
            rc,out=check_buffer(fns[1 if op=="hex2bin" else 2],refs,op,raw,old,n,bool(i&1),i%8)
            counts[op]+=1;result(rc,out)
        g=Guard(b"",True);bad=untouched=zero=0
        try:
            p=g.base
            for n in (1,CAP,CAP+1,MASK):
                for fn in fns[1:]:
                    assert fn(p,0,p,0,n)==INVALID
                    bad+=1
            for fn in fns[1:]:
                assert fn(p,0,p,0,0)==0
                zero+=1
        finally:g.close()
        for op,src,old,count in (("hex2bin",b"a",b"\x91",1),("hex2bin",b"ab",b"",1),
                                 ("bin2hex",b"a",b"\x91",1),("bin2hex",b"",b"\x91"*2,1),
                                 ("hex2bin",b"a"*65538,b"\x91"*32769,32769),
                                 ("bin2hex",b"a"*32769,b"\x91"*65538,32769)):
            sg=Guard(src,True);dg=WriteGuard(old,True)
            try:
                fn=fns[1 if op=="hex2bin" else 2]
                assert fn(dg.pointer,len(old),sg.pointer,len(src),count)==INVALID
                dg.check(old);untouched+=1
            finally:dg.close();sg.close()
        # Change uppercase mask to 0xff; keep caller the same, then execute
        # the actual linked conversion on lowercase a (expected 0x0a).
        needle=b'upper_mask:u64 = const() {"value":223}'
        assert digit.count(needle)==1
        mutant=digit.replace(needle,b'upper_mask:u64 = const() {"value":255}')
        neg=d/"negative";neg.mkdir()
        mf,mb=hbuild(comp,mutant,buffer,neg,False)
        assert mb["buffer_object_sha256"]==build["buffer_object_sha256"]
        assert mb["digit_object_sha256"]!=build["digit_object_sha256"]
        sg=Guard(b"0a",True);dg=WriteGuard(b"\x91",True)
        try:
            assert mf[1](dg.pointer,1,sg.pointer,2,1)==EINVALID
            dg.check(dg.data)
            assert dec_model(sg.data,dg.data,1)==(0,b"\x0a")
            for r in refs:
                rd=WriteGuard(dg.data,True)
                try:
                    assert r[1](rd.pointer,sg.pointer,1)==0;rd.check(b"\x0a")
                finally:rd.close()
        finally:dg.close();sg.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary pure generic hex digit/buffer conversion",
                "compiler_sha256":COMPILER_SHA,"digit_source_sha256":sha(digit),"buffer_source_sha256":sha(buffer),
                "original_sha256":ORIGINAL_SHA,"original_git_blob":ORIGINAL_BLOB,"header_sha256":HEADER_SHA,
                "original_function_extraction_sha256":csha,"original_references":reports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "all_hex2bin_byte_pairs":65536,"invalid_digit_partial_prefix_rows":partial,
                "invalid_guard_rows":bad,"malformed_capture_unchanged_rows":untouched,"zero_extent_inaccessible_rows":zero,
                "compiled_wrong_digit_provider_rejected":True,"wrong_digit_provider_sha256":mb["digit_object_sha256"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
