#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ordinary Linux string_get_size arithmetic, rounding and formatting."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,elf_sections,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
from linux_string_helpers_native_v1 import ORIGINAL,HEADER,ORIGINAL_SHA,ORIGINAL_BLOB,HEADER_SHA,HEADER_BLOB,COMPILER_SHA
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile

SOURCE=ROOT/"src/linux_string_get_size_v1.hepta"
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    header=locked(HEADER,HEADER_SHA,HEADER_BLOB)
    at=raw.index("int string_get_size(");end=raw.index("\n}",at)+2
    enum_at=header.index("enum string_size_units {");enum_end=header.index("};",enum_at)+2
    c=d/"original.c"
    c.write_text("""#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
typedef uint64_t u64;
typedef uint32_t u32;
#define BIT(x) (1U << (x))
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define do_div(n,base) ({ u32 __r=(u32)((n)%(base)); (n)/=(base); __r; })
#define string_get_size original_string_get_size
"""+header[enum_at:enum_end]+"\n"+raw[at:end]+"\n")
    refs=[];reports=[]
    for opt in ("-O0","-O2"):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,str(c),"-o",str(so))
        lib=C.CDLL(str(so));f=lib.original_string_get_size
        f.argtypes=[U,U,C.c_uint32,P,C.c_int];f.restype=C.c_int
        refs.append(f);reports.append({"optimization":opt,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    raw=native(comp,src);sec=elf_sections(raw)
    records=abi_records(sec[".hia.abi"][1],1)
    assert records==[{"kind":2,"name":"native_linux_string_get_size_v1","parameters":[7,1,1,1],"result":1,"effects":12}]
    obj=d/"size.o";obj.write_bytes(raw);so=link(d,[obj],"size.so")
    lib=C.CDLL(str(so));fn=lib.native_linux_string_get_size_v1
    fn.argtypes=[P,U,U,U,U];fn.restype=U
    assert {line.split()[-1] for line in run("nm","-D","--defined-only",str(so)).decode().splitlines()}=={"native_linux_string_get_size_v1"}
    return fn,{"object_sha256":sha(raw),"object_bytes":len(raw),"shared_sha256":sha(so.read_bytes()),
               "abi":records,"linked_relocations":0,"duplicate_native_build_byte_identical":True}

def formatted(size,block,units):
    binary=bool(units&1);divisor=1024 if binary else 1000
    i=0;remainder=0;j=0
    if block==0:size=0
    if size:
        while block>0xffffffff:
            block=block//divisor;i+=1
        while size>0xffffffff:
            size=size//divisor;i+=1
        coefficient=size*block
        while coefficient>=divisor:
            coefficient,remainder=divmod(coefficient,divisor);i+=1
        j=2 if coefficient<10 else 1 if coefficient<100 else 0
        if binary:remainder=(remainder*1000)//1024
        remainder+=(500,50,5)[j]
        carry,remainder=divmod(remainder,1000)
        size=coefficient+carry
    decimal=str(size)
    if j:decimal+="."+f"{remainder:03d}"[:j]
    prefixes=("", "Ki","Mi","Gi","Ti","Pi","Ei","Zi","Yi") if binary else ("","k","M","G","T","P","E","Z","Y")
    unit=prefixes[i] if i<len(prefixes) else "UNK"
    return (decimal+("" if units&(1<<30) else " ")+unit+("" if units&(1<<31) else "B")).encode()

def model(size,block,units,old):
    if len(old)>65536:return INVALID,old
    text=formatted(size,block,units)
    if not old:return len(text),old
    prefix=text[:len(old)-1]+b"\0"
    return len(text),prefix+old[len(prefix):]

def check(fn,refs,size,block,units,old,end,pad):
    dg=WriteGuard(old,end,pad)
    try:
        rc,want=model(size,block,units,old);assert rc!=INVALID
        got=fn(dg.pointer,len(old),size,block,units)
        assert got==rc,(size,block,units,len(old),got,rc,formatted(size,block,units))
        dg.check(want)
        for ref in refs:
            rd=WriteGuard(old,end,pad)
            try:
                actual=ref(size,block,units&0xffffffff,rd.pointer,len(old))
                assert actual==rc,(size,block,units,actual,rc)
                rd.check(want)
            finally:rd.close()
        return rc,want
    finally:dg.close()

def corpus():
    rng=random.Random(24122526)
    mods=(0,1<<30,1<<31,(1<<30)|(1<<31))
    # Every small integer, rounding and unit thresholds.
    for size in range(10001):
        for binary in (0,1):
            units=binary|mods[size%4]
            yield size,1,units,b"\x91"*16,True,0
    boundaries={0,1,2,9,10,11,99,100,101,999,1000,1001,1023,1024,1025,
                (1<<32)-2,(1<<32)-1,1<<32,(1<<32)+1,MASK-1,MASK}
    for base in (1000,1024):
        value=1
        while value<=MASK:
            boundaries.update(x for x in range(max(0,value-3),min(MASK,value+3)+1))
            value*=base
    boundaries=sorted(boundaries)
    blocks=(0,1,2,512,1000,1024,4096,0xffffffff,1<<32,(1<<32)+1,MASK)
    for i,size in enumerate(boundaries):
        for block in blocks:
            for binary in (0,1):
                for mod in mods:
                    units=binary|mod
                    yield size,block,units,b"\x91"*16,True,0
                    yield size,block,units,b"\x91"*(i%13),False,i%8
    for size,block in ((0,1),(1,0),(1,1),(1005,1),(999999,1),(1048575,1),(MASK,MASK),
                       ((1<<32)-1,(1<<32)-1),(1<<32,1<<32),(1023,1024)):
        for units in range(2):
            for mod in mods:
                for cap in range(17):
                    yield size,block,units|mod|0x80|0x100000000,b"\x91"*cap,True,0
    for i in range(3000):
        size=rng.getrandbits(64)
        block=rng.getrandbits(64)
        units=rng.getrandbits(64)
        yield size,block,units,b"\x91"*rng.randrange(17),bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fn,build=hbuild(comp,src,d);refs,reports,csha=cbuild(d)
        count=truncated=zero=unknown=0;stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fn,refs,*row)
            count+=1;truncated+=int(rc>=len(row[3]));zero+=int(len(row[3])==0)
            unknown+=int(b"UNK" in formatted(*row[:3]))
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        dg=WriteGuard(b"\x91"*65537,True)
        try:
            assert fn(dg.pointer,len(dg.data),MASK,MASK,0)==INVALID;dg.check(dg.data)
        finally:dg.close()
        # Original rounding adds five below the printed second digit:
        # 1005 decimal bytes -> 1.01 kB, not 1.00 kB.
        needle=b'rp2_5:u64 = const() {"value":5}'
        assert src.count(needle)==1
        mutant=src.replace(needle,b'rp2_5:u64 = const() {"value":4}')
        neg=d/"negative";neg.mkdir();mf,mb=hbuild(comp,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        dg=WriteGuard(b"\x91"*16,True)
        try:
            assert mf(dg.pointer,16,1005,1,0)==len(b"1.00 kB")
            wrong=C.string_at(dg.pointer,16)
            assert wrong==b"1.00 kB\0"+b"\x91"*8
            dg.check(wrong)
            assert formatted(1005,1,0)==b"1.01 kB"
            for ref in refs:
                rd=WriteGuard(dg.data,True)
                try:
                    assert ref(1005,1,0,rd.pointer,16)==len(b"1.01 kB")
                    rd.check(b"1.01 kB\0"+b"\x91"*8)
                finally:rd.close()
        finally:dg.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary generic Linux string_get_size formatting of u64 size/block",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,"header_sha256":HEADER_SHA,
                "original_function_extraction_sha256":csha,"original_references":reports,"build":build,
                "valid_rows":count,"original_c_comparisons":count*len(refs),"truncation_rows":truncated,
                "zero_extent_rows":zero,"unknown_unit_rows":unknown,"invalid_unchanged_rows":1,
                "guard_pages_and_exact_destination_with_canaries":True,"result_stream_sha256":stream.hexdigest(),
                "compiled_wrong_rounding_rejected":True,"wrong_rounding_object_sha256":mb["object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
