#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generic overlapping memmove and linked Linux bcmp→memcmp native HIA."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,extract,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

MOVE=ROOT/"src/linux_string_move_v1.hepta"
BCMP=ROOT/"src/linux_bcmp_v1.hepta"
PROVIDER=ROOT/"src/linux_string_v1.hepta"
PROVIDER_SHA="eb4d0e706dddd01a7acbc8cb7f753989cede8e7735c7c46b1f23f0e2ae1ab46a"
PROVIDER_OBJ_SHA="a3df54e0ae7ed51d9c0f561782ff160880d8898cd936fbe44cfb86a6efd31827"
assert __debug__

def native(comp,source):
    raw=run(str(comp),input=source,env={"PATH":""})
    assert raw and raw==run(str(comp),input=source,env={"PATH":""})
    return raw

def abi_records(abi,count):
    assert abi[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",abi,8)==(1,count,320)
    records=[]
    for i in range(count):
        at=32+i*320
        kind,length,arity,typ,effects=struct.unpack_from("<5Q",abi,at)
        params=list(struct.unpack_from("<"+"Q"*arity,abi,at+40))
        name=abi[at+168:at+168+length].decode()
        records.append({"kind":kind,"name":name,"parameters":params,"result":typ,"effects":effects})
    return records

def link(d,objects,name):
    so=d/name
    run("ld","-shared","-z","noexecstack","-Bsymbolic","--no-undefined",*(str(x) for x in objects),"-o",str(so))
    assert not run("nm","-u",str(so)).strip()
    assert b"NEEDED" not in run("readelf","-Wd",str(so))
    assert b"There are no relocations" in run("readelf","-Wr",str(so))
    return so

def move_build(comp,src,d):
    raw=native(comp,src)
    sec=elf_sections(raw)
    records=abi_records(sec[".hia.abi"][1],2)
    assert records==[
        {"kind":2,"name":"native_linux_memmove_v1","parameters":[7,1,1,1],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_memscan_v1","parameters":[6,1,1],"result":1,"effects":10}]
    strings=sec[".strtab"][1]
    names=[]
    for off,info,_,ndx,_,size in struct.iter_unpack("<IBBHQQ",sec[".symtab"][1]):
        if info>>4==1:
            assert ndx and info&15==2 and size
            names.append(strings[off:strings.index(b"\0",off)].decode())
    assert sorted(names)==sorted(r["name"] for r in records)
    p=d/"move.o"
    p.write_bytes(raw)
    so=link(d,[p],"move.so")
    lib=C.CDLL(str(so))
    move=lib.native_linux_memmove_v1
    scan=lib.native_linux_memscan_v1
    move.argtypes=[P,U,U,U,U]
    scan.argtypes=[P,U,U,U]
    move.restype=scan.restype=U
    return move,scan,{"object_sha256":sha(raw),"object_bytes":len(raw),"shared_sha256":sha(so.read_bytes()),
                      "duplicate_native_build_byte_identical":True,"abi":records}

def bcmp_build(comp,source,provider,d,qualified_provider=True):
    raw=native(comp,source)
    pobj=native(comp,provider)
    if qualified_provider:
        assert sha(provider)==PROVIDER_SHA and sha(pobj)==PROVIDER_OBJ_SHA
    sec=elf_sections(pobj)
    assert any(r["name"]=="native_linux_memcmp_v1" for r in abi_records(sec[".hia.abi"][1],4))
    cp=d/"caller.o"
    pp=d/"provider.o"
    cp.write_bytes(raw)
    pp.write_bytes(pobj)
    abi_path=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(abi_path),str(cp),str(d/"caller-abi-readback.o"))
    assert cp.read_bytes()==raw
    records=abi_records(abi_path.read_bytes(),2)
    assert records==[
        {"kind":2,"name":"native_linux_bcmp_v1","parameters":[6,6,1],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_memcmp_v1","parameters":[6,6,1],"result":1,"effects":10}]
    reloc=run("readelf","-Wr",str(cp)).decode()
    assert "contains 1 entry" in reloc and "R_X86_64_PLT32" in reloc and "native_linux_memcmp_v1 - 4" in reloc
    assert re.findall(r"\bR_X86_64_\w+",reloc)==["R_X86_64_PLT32"]
    assert b" U native_linux_memcmp_v1" in run("nm","-u",str(cp))
    # No fallback provider: the ordinary link must reject a missing definition.
    missing=subprocess.run(["ld","-shared","--no-undefined",str(cp),"-o",str(d/"missing.so")],
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
    assert missing.returncode!=0 and b"native_linux_memcmp_v1" in missing.stderr
    so=link(d,[cp,pp],"bcmp.so")
    lib=C.CDLL(str(so))
    fn=lib.native_linux_bcmp_v1
    fn.argtypes=[P,U,P,U,U]
    fn.restype=U
    return fn,{"caller_object_sha256":sha(raw),"provider_object_sha256":sha(pobj),
               "caller_object_bytes":len(raw),"provider_object_bytes":len(pobj),
               "linked_sha256":sha(so.read_bytes()),"abi":records,
               "validated_import_relocation":"R_X86_64_PLT32 native_linux_memcmp_v1",
               "linked_relocations":0,"missing_provider_link_rejected":True,
               "duplicate_native_build_byte_identical":True}

def build_c(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    defs=[extract(raw,op) for op in ("memmove","memscan","memcmp","bcmp")]
    c=d/"original.c"
    prefix="""#include <stddef.h>
#define __visible
#define get_unaligned(p) ({ __typeof__(*(p)) t; __builtin_memcpy((void *)&t,(p),sizeof(t)); t; })
"""
    c.write_text(prefix+"".join("#define "+op+" original_"+op+"\n"
        for op in ("memmove","memscan","memcmp","bcmp"))+"\n".join(defs))
    refs=[]
    reports=[]
    for opt,fast in (("-O0",False),("-O2",False),("-O2",True)):
        so=d/("original"+str(len(refs))+".so")
        flags=["-DCONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS"] if fast else []
        run("cc","-shared","-fPIC","-fno-builtin","-fno-strict-aliasing",opt,*flags,str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for op in ("memmove","memscan","bcmp"):
            f=getattr(lib,"original_"+op)
            f.argtypes=[P,P,C.c_size_t] if op!="memscan" else [P,C.c_int,C.c_size_t]
            f.restype=C.c_int if op=="bcmp" else P
            fns[op]=f
        refs.append(fns)
        reports.append({"optimization":opt,"efficient_unaligned_memcmp":fast,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def moved(data,dst,src,n):
    return data[:dst]+data[src:src+n]+data[dst+n:]

def check_move(fn,refs,data,dst,src,n,end,pad):
    want=moved(data,dst,src,n)
    g=WriteGuard(data,end,pad)
    try:
        assert fn(g.pointer,len(data),dst,src,n)==dst
        g.check(want)
        for ref in refs:
            rd=WriteGuard(data,end,pad)
            try:
                assert ref["memmove"](rd.pointer+dst,rd.pointer+src,n)==rd.pointer+dst
                rd.check(want)
            finally:
                rd.close()
        return want
    finally:
        g.close()

def move_cases():
    rng=random.Random(24122960)
    for length in range(25):
        data=bytes((i*37+9)%256 for i in range(length))
        for dst in range(length+1):
            for src in range(length+1):
                for n in range(min(length-dst,length-src)+1):
                    yield data,dst,src,n,True,0
    for length in (63,64,65,127,128,129,255,256,257,4095,4096,4097,65535,65536):
        data=rng.randbytes(length)
        for n in (0,1,length//2,length-1,length):
            for dst,src in ((0,0),(0,length-n),(length-n,0),(min(1,length-n),0),(0,min(1,length-n))):
                yield data,dst,src,n,True,0
                yield data,dst,src,n,False,0
    for i in range(1000):
        length=rng.randrange(513)
        dst=rng.randrange(length+1)
        src=rng.randrange(length+1)
        n=rng.randrange(min(length-dst,length-src)+1)
        yield rng.randbytes(length),dst,src,n,bool(i%2),i%8

def check_scan(fn,refs,data,c,n):
    g=Guard(data,True)
    try:
        pos=data[:n].find(bytes([c&255]))
        want=n if pos<0 else pos
        actual=fn(g.pointer,len(data),c,n)
        assert actual==want
        assert all(r["memscan"](g.pointer,C.c_int(c&0xffffffff).value,n)-g.pointer==want for r in refs)
        return actual
    finally:
        g.close()

def check_bcmp(fn,refs,a,b,n):
    ga=Guard(a,True)
    gb=Guard(b,False)
    try:
        want=next(((x-y)&MASK for x,y in zip(a[:n],b[:n]) if x!=y),0)
        result=fn(ga.pointer,len(a),gb.pointer,len(b),n)
        assert result==want
        assert all(r["bcmp"](ga.pointer,gb.pointer,n)&MASK==want for r in refs)
        return result
    finally:
        ga.close()
        gb.close()

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    src=MOVE.read_bytes()
    caller=BCMP.read_bytes()
    provider=PROVIDER.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        move,scan,mbuild=move_build(comp,src,d)
        bcmp,bbuild=bcmp_build(comp,caller,provider,d)
        refs,creport,csha=build_c(d)
        counts={"memmove":0,"memscan":0,"bcmp":0}
        direction_counts={"forward_overlap":0,"backward_overlap":0,"same_offset":0,"disjoint_or_zero":0}
        stream=hashlib.sha256()
        for data,dst,s,n,end,pad in move_cases():
            got=check_move(move,refs,data,dst,s,n,end,pad)
            counts["memmove"]+=1
            if n and dst==s: direction_counts["same_offset"]+=1
            elif n and dst<s<dst+n: direction_counts["forward_overlap"]+=1
            elif n and s<dst<s+n: direction_counts["backward_overlap"]+=1
            else: direction_counts["disjoint_or_zero"]+=1
            stream.update(struct.pack("<Q",len(got)))
            stream.update(got)
        for a in range(256):
            for b in range(256):
                v=check_scan(scan,refs,bytes([a]),b|(1<<32),1)
                counts["memscan"]+=1
                stream.update(struct.pack("<Q",v))
                v=check_bcmp(bcmp,refs,bytes([a]),bytes([b]),1)
                counts["bcmp"]+=1
                stream.update(struct.pack("<Q",v))
        for n in (0,1,7,8,9,15,16,17,63,64,65,4095,4096,4097,65535,65536):
            a=b"z"*n
            b=(b"z"*(n-1)+b"a") if n else b""
            for c in (0,ord("z"),ord("a")):
                value=check_scan(scan,refs,a,c,n)
                stream.update(struct.pack("<Q",value))
                counts["memscan"]+=1
            for data in (a,b):
                value=check_bcmp(bcmp,refs,a,data,n)
                stream.update(struct.pack("<Q",value))
                counts["bcmp"]+=1
        alias=0
        for size in (0,1,7,8,16,17,31,64,255):
            data=bytes((i*47+19)&255 for i in range(size))
            g=Guard(data,True)
            try:
                for shift in sorted({0,min(1,size),size//2,size}):
                    n=size-shift
                    want=next(((x-y)&MASK for x,y in zip(data[:n],data[shift:]) if x!=y),0)
                    assert bcmp(g.pointer,size,g.pointer+shift,n,n)==want
                    assert all(r["bcmp"](g.pointer,g.pointer+shift,n)&MASK==want for r in refs)
                    alias+=1
            finally:
                g.close()
        g=Guard(b"",True)
        bad=0
        zero=0
        try:
            p=g.base
            for dst,s,n,size in ((1,0,0,0),(0,1,0,0),(MASK,0,1,0),(0,MASK,1,0),(0,0,1,0),
                                  (0,0,CAP+1,CAP),(0,0,CAP+1,CAP+1),(MASK,MASK,0,MASK)):
                assert move(p,size,dst,s,n)==INVALID
                bad+=1
            for n in (1,CAP,CAP+1,MASK):
                assert scan(p,0,0,n)==INVALID
                assert bcmp(p,0,p,n,n)==INVALID
                assert bcmp(p,n,p,0,n)==INVALID
                bad+=3
            assert move(p,0,0,0,0)==0
            assert scan(p,0,0,0)==0
            assert bcmp(p,0,p,0,0)==0
            zero=3
        finally:
            g.close()
        untouched=0
        for dst,s,n in ((3,0,14),(0,3,14),(17,0,0),(0,17,0),(MASK,0,1)):
            g=WriteGuard(b"\x81"*16,True)
            try:
                assert move(g.pointer,16,dst,s,n)==INVALID
                g.check(g.data)
                untouched+=1
            finally:
                g.close()
        # Reverse the chosen copy direction, then execute on one actual
        # overlapping mutable capture. The original memmove copies correctly.
        needle=b"d_forward:bool = compare.le(d_destination,d_source)"
        assert src.count(needle)==1
        mutant=src.replace(needle,b"d_forward:bool = compare.ge(d_destination,d_source)")
        neg=d/"move-negative"
        neg.mkdir()
        wrong_move,_,negmb=move_build(comp,mutant,neg)
        assert negmb["object_sha256"]!=mbuild["object_sha256"]
        g=WriteGuard(b"abcdef",True)
        try:
            assert wrong_move(g.pointer,6,1,0,5)==1
            actual=C.string_at(g.pointer,6)
            assert actual==b"aaaaaa" and actual!=moved(g.data,1,0,5)
            g.check(actual)
            for ref in refs:
                rg=WriteGuard(g.data,True)
                try:
                    assert ref["memmove"](rg.pointer+1,rg.pointer,5)==rg.pointer+1
                    rg.check(moved(rg.data,1,0,5))
                finally:
                    rg.close()
        finally:
            g.close()
        # Compile and link the unchanged bcmp caller against a deliberately
        # altered memcmp provider: the composed bcmp must change as well.
        needle=b"result:u64 = int.sub.wrap(l_value,r_value)"
        assert provider.count(needle)==1
        wrong_provider=provider.replace(needle,b"result:u64 = int.sub.wrap(r_value,l_value)")
        neg2=d/"provider-negative"
        neg2.mkdir()
        wrong_bcmp,negbb=bcmp_build(comp,caller,wrong_provider,neg2,False)
        assert negbb["caller_object_sha256"]==bbuild["caller_object_sha256"]
        assert negbb["provider_object_sha256"]!=bbuild["provider_object_sha256"]
        a=Guard(b"a",True)
        b=Guard(b"b",True)
        try:
            assert wrong_bcmp(a.pointer,1,b.pointer,1,1)==1
            assert all(r["bcmp"](a.pointer,b.pointer,1)==-1 for r in refs)
        finally:
            a.close()
            b.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary single-buffer overlap and linked generic Linux bcmp→memcmp",
                "compiler_sha256":COMPILER_SHA,"move_source_sha256":sha(src),"bcmp_source_sha256":sha(caller),
                "provider_source_sha256":sha(provider),"original_sha256":ORIGINAL_SHA,
                "original_function_extraction_sha256":csha,"original_references":creport,
                "move_build":mbuild,"linked_bcmp_build":bbuild,"valid_rows_by_export":counts,
                "valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "memmove_direction_rows":direction_counts,"bcmp_overlapping_read_rows":alias,
                "invalid_guard_rows":bad,"invalid_destination_unchanged_rows":untouched,
                "zero_extent_inaccessible_pointer_rows":zero,"result_stream_sha256":stream.hexdigest(),
                "compiled_wrong_direction_rejected":True,"wrong_move_object_sha256":negmb["object_sha256"],
                "compiled_wrong_provider_rejected":True,"wrong_provider_object_sha256":negbb["provider_object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
