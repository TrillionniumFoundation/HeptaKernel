#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary Linux ctype table/accessor and byte macro semantics."""
from linux_string_native_v1 import C,U,sha,run,elf_sections,ROOT
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import native,abi_records,link
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import sys
import tempfile

sys.path.insert(0,str(ROOT/"tools"))
from author_linux_ctype_v1 import generate,data_table,MASKS,OPS

SOURCE=ROOT/"src/linux_ctype_v1.hepta"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
assert __debug__

def cbuild(d):
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB)
    wrappers=[]
    for op in OPS:
        if op=="ctype_mask":expr="__ismask(raw)"
        elif op=="tolower_fast_byte":expr="(unsigned char)_tolower((char)raw)"
        else:expr=op+"(raw)"
        wrappers.append("unsigned original_"+op+"(int raw) { return (unsigned)("+expr+"); }")
    c=d/"wrappers.c"
    c.write_text("#include <linux/ctype.h>\n"+"\n".join(wrappers)+"\n")
    shim=d/"linux";shim.mkdir()
    (shim/"compiler.h").write_text("/* No annotations required. */\n")
    (shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,
            "-fsigned-char" if signed else "-funsigned-char","-I"+str(d),"-I"+str(BASE/"include"),str(c),str(TABLE),"-o",str(so))
        lib=C.CDLL(str(so));fns={}
        actual=bytes((C.c_uint8*256).in_dll(lib,"_ctype"))
        assert actual==data_table()
        for op in OPS:
            fn=getattr(lib,"original_"+op)
            fn.argtypes=[C.c_int];fn.restype=C.c_uint32
            fns[op]=fn
        refs.append(fns)
        reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes()),
                        "actual_original_table_sha256":sha(actual)})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,source,d):
    raw=native(comp,source);sec=elf_sections(raw);records=abi_records(sec[".hia.abi"][1],len(OPS))
    assert len(records)==18
    for op,record in zip(OPS,records):
        effect=8 if op in ("ctype_mask","tolower","toupper",*MASKS.keys()) else 0
        assert record=={"kind":2,"name":"native_linux_"+op+"_v1","parameters":[1],"result":1,"effects":effect}
    obj=d/"ctype.o";obj.write_bytes(raw);so=link(d,[obj],"ctype.so")
    assert {x.split()[-1] for x in run("nm","-D","--defined-only",str(so)).decode().splitlines()}=={r["name"] for r in records}
    lib=C.CDLL(str(so));fns={}
    for op in OPS:
        fn=getattr(lib,"native_linux_"+op+"_v1");fn.argtypes=[U];fn.restype=U;fns[op]=fn
    return fns,{"object_sha256":sha(raw),"object_bytes":len(raw),"shared_sha256":sha(so.read_bytes()),
                "abi":records,"linked_relocations":0,"duplicate_native_build_byte_identical":True}

def model(op,raw,table):
    byte=raw&255
    mask=table[byte]
    if op=="ctype_mask":return mask
    if op in MASKS:return int(bool(mask&MASKS[op]))
    if op=="isascii":return int(byte<=127)
    if op=="toascii":return byte&127
    if op=="isdigit":return int(48<=(raw&0xffffffff)<=57)
    if op=="isodigit":return int(48<=byte<=55)
    if op=="tolower":return (byte+32 if mask&1 else byte)&255
    if op=="toupper":return (byte-32 if mask&2 else byte)&255
    if op=="tolower_fast_byte":return byte|32
    raise AssertionError(op)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes();assert source==generate().encode()
    table=data_table()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,source,d);refs,reports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256()
        values=[]
        for byte in range(256):
            values.extend((byte,byte|0x100,byte|(1<<32),byte|0xffffffffffffff00))
        rng=random.Random(2416124)
        values.extend(rng.getrandbits(64) for _ in range(10000))
        values.extend((0,0x7fffffff,0x80000000,0xffffffff,0x100000030,0x130,0xffffffffffffffff))
        for raw in values:
            for op in OPS:
                actual=fns[op](raw);want=model(op,raw,table)
                original=[r[op](C.c_int(raw&0xffffffff).value) for r in refs]
                assert actual==want and all(v==want for v in original),(op,hex(raw),actual,want,original)
                counts[op]+=1;stream.update(struct.pack("<Q",actual))
        # Flip the _U bit of byte 'A' in the packed word. The resulting
        # wrong native table, classification and case conversion are observable.
        word=int.from_bytes(table[64:72],"little")
        old=f't8_9_word:u64 = const() {{"value":{word}}}'.encode()
        assert source.count(old)==1
        mutant=source.replace(old,f't8_9_word:u64 = const() {{"value":{word^(1<<8)}}}'.encode())
        neg=d/"negative";neg.mkdir();mf,mb=hbuild(comp,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        assert mf["ctype_mask"](65)!=model("ctype_mask",65,table)
        assert mf["isupper"](65)==0 and mf["tolower"](65)==65
        assert all(r["isupper"](65)==1 and r["tolower"](65)==97 for r in refs)
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary exact Linux byte ctype data accessor and scalar helper profiles",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"table_source_sha256":TABLE_SHA,
                "header_source_sha256":CTYPE_SHA,"original_table_bytes":256,"original_table_data_sha256":sha(table),
                "original_wrapper_source_sha256":csha,"original_references":reports,"build":build,
                "all_table_entries_exact":True,"valid_rows_by_export":counts,"valid_rows":sum(counts.values()),
                "original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":stream.hexdigest(),
                "deterministic_source_authoring_matches":True,"compiled_wrong_table_rejected":True,
                "wrong_table_object_sha256":mb["object_sha256"],"production_data_symbol_replaced":False}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
