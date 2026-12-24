#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary Linux BCD runtime functions and u8 validity macro."""
from linux_string_native_v1 import C,U,sha,run,elf_sections,ROOT
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile

BASE=ROOT/"tests/linux_reference/bcd_locked"
ORIGINAL=BASE/"lib/bcd.c"
HEADER=BASE/"include/linux/bcd.h"
ORIGINAL_SHA="d63fd6903c452ff6c755509344760f34593b0bd77d8a824225164b4c74361d0d"
ORIGINAL_BLOB="c5e79ba9cd7b722d782c990d5f9f61b1cd661524"
HEADER_SHA="16459e038eeb79c58b829cb8371f58fd97c70e28c4101e39092efacd7b32da3a"
HEADER_BLOB="abbc8149178e6b2bf29448f1a5a9dced4f88d286"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SOURCE=ROOT/"src/linux_bcd_v1.hepta"
OPS=("bcd2bin","bin2bcd","bcd_is_valid_u8")
MASK32=(1<<32)-1
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    locked(HEADER,HEADER_SHA,HEADER_BLOB)
    defs=[]
    for sig in ("unsigned _bcd2bin(","unsigned char _bin2bcd("):
        at=raw.index(sig);end=raw.index("\n}",at)+2
        defs.append(raw[at:end])
    c=d/"original.c"
    c.write_text("#include <stdint.h>\ntypedef uint8_t u8;\n#define _bcd2bin original_bcd2bin\n#define _bin2bcd original_bin2bcd\n"
                 +"#include <linux/bcd.h>\n"+"\n".join(defs)+
                 "\nunsigned original_bcd_is_valid_u8(unsigned char value) { return bcd_is_valid(value); }\n"
                 "unsigned original_const_bcd2bin(unsigned char value) { return const_bcd2bin(value); }\n"
                 "unsigned char original_const_bin2bcd(unsigned value) { return const_bin2bcd(value); }\n")
    shim=d/"linux";shim.mkdir()
    (shim/"compiler.h").write_text("#define __attribute_const__ __attribute__((const))\n")
    refs=[];reports=[]
    for opt in ("-O0","-O2"):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-I"+str(d),"-I"+str(BASE/"include"),str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        a=lib.original_bcd2bin;a.argtypes=[C.c_uint8];a.restype=C.c_uint32
        b=lib.original_bin2bcd;b.argtypes=[C.c_uint32];b.restype=C.c_uint8
        cfn=lib.original_bcd_is_valid_u8;cfn.argtypes=[C.c_uint8];cfn.restype=C.c_uint32
        ca=lib.original_const_bcd2bin;ca.argtypes=[C.c_uint8];ca.restype=C.c_uint32
        cb=lib.original_const_bin2bcd;cb.argtypes=[C.c_uint32];cb.restype=C.c_uint8
        refs.append((a,b,cfn,ca,cb));reports.append({"optimization":opt,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,d):
    raw=native(comp,source);sec=elf_sections(raw)
    records=abi_records(sec[".hia.abi"][1],3)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[1],"result":1,"effects":8} for op in OPS]
    obj=d/"bcd.o";obj.write_bytes(raw)
    so=link(d,[obj],"bcd.so")
    lib=C.CDLL(str(so));fns=[]
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[U];f.restype=U;fns.append(f)
    assert {line.split()[-1] for line in run("nm","-D","--defined-only",str(so)).decode().splitlines()}=={r["name"] for r in records}
    return fns,{"object_sha256":sha(raw),"object_bytes":len(raw),"shared_sha256":sha(so.read_bytes()),
                "abi":records,"duplicate_native_build_byte_identical":True,"linked_relocations":0}

def bcd_model(x):
    x&=255
    return (x%16)+10*(x//16)

def valid_model(x):
    x&=255
    return int(x%16<10 and x//16<10)

def bin_model(x):
    # Exact unsigned-32-bit intermediate arithmetic is observable outside
    # decimal 0..99. Python modulus makes the wrap independent of C/HIA.
    x=x%(1<<32)
    t=((x*103)%(1<<32))//1024
    return (((t*16)%(1<<32)) | ((x-t*10)%(1<<32)))%256

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,reports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256();roundtrip=0
        for n in range(256):
            for high in (0,1<<32,0xffffffffffffff00):
                raw=n|high
                actual=fns[0](raw);valid=fns[2](raw)
                assert actual==bcd_model(raw) and valid==valid_model(raw)
                assert all(r[0](n)==actual and r[2](n)==valid and r[3](n)==actual for r in refs)
                counts["bcd2bin"]+=1;counts["bcd_is_valid_u8"]+=1
                stream.update(struct.pack("<QQ",actual,valid))
        values=list(range(65536))
        # Test each multiplier overflow boundary in the full u32 domain.
        for k in range(1,104):
            boundary=((1<<32)*k+102)//103
            values.extend(x for x in range(boundary-2,boundary+3) if 0<=x<=MASK32)
        rng=random.Random(241225)
        values.extend(rng.getrandbits(64) for _ in range(10000))
        values.extend((MASK32,MASK32-1,1<<32,(1<<64)-1))
        for raw in values:
            actual=fns[1](raw);want=bin_model(raw)
            assert actual==want and all(r[1](raw&MASK32)==want for r in refs)
            counts["bin2bcd"]+=1;stream.update(struct.pack("<Q",actual))
            if raw<100:
                decimal=(raw//10)*16+(raw%10)
                assert want==decimal
                assert fns[0](actual)==raw and fns[2](actual)==1
                assert all(r[4](raw)==actual for r in refs)
                roundtrip+=1
        old=b'multiplier:u64 = const() {"value":103}'
        assert src.count(old)==1
        mutant=src.replace(old,b'multiplier:u64 = const() {"value":102}')
        neg=d/"negative";neg.mkdir();mf,mb=hbuild(comp,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        assert mf[1](10)!=bin_model(10) and all(r[1](10)==0x10 for r in refs)
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary generic BCD runtime scalar conversions and u8 validity macro",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "original_git_blob":ORIGINAL_BLOB,"header_sha256":HEADER_SHA,"original_function_extraction_sha256":csha,
                "original_references":reports,"build":build,"valid_rows_by_export":counts,"valid_rows":sum(counts.values()),
                "original_c_comparisons":sum(counts.values())*len(refs),"decimal_roundtrip_rows":roundtrip,
                "result_stream_sha256":stream.hexdigest(),"compiled_wrong_multiplier_rejected":True,
                "wrong_multiplier_object_sha256":mb["object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
