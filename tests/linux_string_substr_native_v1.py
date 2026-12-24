#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux generic substring search, original C and ordinary native HIA."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,extract,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_sized_strscpy_native_v1 import locked
import argparse
import hashlib
import itertools
import json
import random
from pathlib import Path
import struct
import tempfile

SOURCE=ROOT/"src/linux_string_substr_v1.hepta"
OPS=("strnstr","strstr")
EXPORTS=["native_linux_"+x+"_v1" for x in OPS]
assert __debug__

def build_c(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    definitions=[]
    for name in OPS:
        at=raw.index("char *"+name+"(")
        end=raw.index("\n}",at)+2
        definitions.append(raw[at:end])
    definitions += [extract(raw,"strlen"),extract(raw,"memcmp")]
    c=d/"original.c"
    prefix="""#include <stddef.h>
#define __visible
#define get_unaligned(p) ({ __typeof__(*(p)) t; __builtin_memcpy((void *)&t,(p),sizeof(t)); t; })
"""
    c.write_text(prefix+"".join("#define "+name+" original_"+name+"\n"
        for name in (*OPS,"strlen","memcmp"))+"\n".join([definitions[2],definitions[3],definitions[0],definitions[1]])+"\n")
    refs=[]
    reports=[]
    for opt,fast in (("-O0",False),("-O2",False),("-O2",True)):
        so=d/("original"+str(len(refs))+".so")
        flags=["-DCONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS"] if fast else []
        run("cc","-shared","-fPIC","-fno-builtin","-fno-strict-aliasing",opt,*flags,str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op)
            f.argtypes=[P,P,C.c_size_t] if op=="strnstr" else [P,P]
            f.restype=P
            fns[op]=f
        refs.append(fns)
        reports.append({"optimization":opt,"efficient_unaligned_memcmp":fast,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def build_hia(comp,source,d):
    raw=run(str(comp),input=source,env={"PATH":""})
    assert raw and raw==run(str(comp),input=source,env={"PATH":""})
    sec=elf_sections(raw)
    abi=sec[".hia.abi"][1]
    assert abi[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",abi,8)==(1,2,320)
    records=[]
    for i,name in enumerate(EXPORTS):
        at=32+i*320
        kind,length,arity,typ,effects=struct.unpack_from("<5Q",abi,at)
        assert (kind,arity,typ,effects)==(2,3 if i==0 else 2,1,10)
        assert abi[at+168:at+168+length].decode()==name
        params=list(struct.unpack_from("<"+"Q"*arity,abi,at+40))
        assert params==([6,6,1] if i==0 else [6,6])
        records.append({"name":name,"parameters":params,"result":1,"effects":10})
    strings=sec[".strtab"][1]
    names=[]
    for off,info,_,ndx,_,size in struct.iter_unpack("<IBBHQQ",sec[".symtab"][1]):
        if info>>4==1:
            assert ndx and info&15==2 and size
            names.append(strings[off:strings.index(b"\0",off)].decode())
    assert sorted(names)==sorted(EXPORTS)
    obj=d/"subject.o"
    obj.write_bytes(raw)
    so=d/"subject.so"
    run("ld","-shared","-z","noexecstack",str(obj),"-o",str(so))
    assert not run("nm","-u",str(so)).strip()
    assert b"NEEDED" not in run("readelf","-Wd",str(so))
    lib=C.CDLL(str(so))
    fns={}
    for op,export in zip(OPS,EXPORTS):
        f=getattr(lib,export)
        f.argtypes=[P,U,P,U,U] if op=="strnstr" else [P,U,P,U]
        f.restype=U
        fns[op]=f
    return fns,{"object_bytes":len(raw),"object_sha256":sha(raw),"shared_sha256":sha(so.read_bytes()),
                "duplicate_native_build_byte_identical":True,"abi":records}

def model(op,hay,needle,n):
    z=needle[:4096].find(b"\0")
    if z==-1:
        return INVALID
    needle=needle[:z]
    if not needle:
        return 0
    if op=="strnstr":
        if n<len(needle):
            return MASK
        if n>CAP or n>len(hay):
            return INVALID
        hay=hay[:n]
    else:
        z=hay[:CAP].find(b"\0")
        if z==-1:
            return INVALID
        hay=hay[:z]
    result=hay.find(needle)
    return result if result>=0 else MASK

def check(fns,refs,op,hay,needle,n,end,pad):
    a=Guard(hay,end,pad)
    b=Guard(needle,not end,pad)
    try:
        if op=="strnstr":
            result=fns[op](a.pointer,len(hay),b.pointer,len(needle),n)
            values=[r[op](a.pointer,b.pointer,n) for r in refs]
        else:
            result=fns[op](a.pointer,len(hay),b.pointer,len(needle))
            values=[r[op](a.pointer,b.pointer) for r in refs]
        values=[v-a.pointer if v else MASK for v in values]
        expected=model(op,hay,needle,n)
        assert expected!=INVALID
        assert result==expected and all(v==expected for v in values),(
            op,hay[:15].hex(),needle[:15].hex(),n,result,values,expected)
        return result
    finally:
        a.close()
        b.close()

def corpus():
    needles=[bytes(x)+b"\0" for length in range(5)
             for x in itertools.product((1,255),repeat=length)]
    for length in range(6):
        for tup in itertools.product((0,1,255),repeat=length):
            hay=bytes(tup)
            for needle in needles:
                for count in sorted({0,length//2,length}):
                    yield "strnstr",hay,needle,count,True,0
                yield "strstr",hay+b"\0",needle,0,True,0
    rng=random.Random(2486251)
    for i in range(800):
        n=rng.randrange(257)
        hay=rng.randbytes(n)
        if i%2==0 and n:
            a=rng.randrange(n)
            b=rng.randrange(a,n+1)
            needle=hay[a:b]+b"\0"+b"tail"
        else:
            needle=rng.randbytes(rng.randrange(40))+b"\0"
        yield "strnstr",hay,needle,rng.randrange(n+1),bool(i&1),i%8
        yield "strstr",hay+b"\0",needle,0,bool(i&1),i%8
    # Last legal offset, repeated-prefix mismatch, embedded NUL in bounded
    # haystack, and the two view caps.
    for length in (7,8,9,63,64,65,127,128,129,4095,4096,4097,65535,65536):
        hay=b"a"*(length-3)+b"xyz"
        yield "strnstr",hay,b"xyz\0",length,True,0
        yield "strnstr",hay,b"xyz\0",length-1,True,0
        if length<CAP:
            yield "strstr",hay+b"\0",b"xyz\0",0,True,0
        lim=min(length,4095)
        needle=b"a"*(lim-1)+b"b\0"
        short=b"a"*lim+b"b"
        yield "strnstr",short,needle,len(short),True,0
        yield "strstr",short+b"\0",needle,0,True,0
    yield "strnstr",b"\0x\0ab",b"ab\0",5,True,0
    yield "strstr",b"\0x\0ab\0",b"ab\0",0,True,0

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=build_hia(comp,source,d)
        refs,creport,csha=build_c(d)
        counts={op:0 for op in OPS}
        stream=hashlib.sha256()
        for row in corpus():
            result=check(fns,refs,*row)
            counts[row[0]]+=1
            stream.update(struct.pack("<Q",result))
        guard=Guard(b"",True)
        empty=Guard(b"\0",True)
        needle=Guard(b"ab\0",True)
        missing=Guard(b"a"*4096,True)
        no_nul_hay=Guard(b"a"*CAP,True)
        precedence=0
        invalid=0
        try:
            p=guard.base
            for n in (0,1,CAP,MASK):
                # Original C returns hay immediately for an empty needle,
                # even if the haystack address cannot be dereferenced.
                assert fns["strnstr"](p,0,empty.pointer,1,n)==0
                assert all(r["strnstr"](p,empty.pointer,n)==p for r in refs)
                precedence+=1
            assert fns["strstr"](p,0,empty.pointer,1)==0
            assert all(r["strstr"](p,empty.pointer)==p for r in refs)
            precedence+=1
            for n in (0,1):
                assert fns["strnstr"](p,0,needle.pointer,3,n)==MASK
                assert all(not r["strnstr"](p,needle.pointer,n) for r in refs)
                precedence+=1
            for n in (2,3,CAP,MASK):
                assert fns["strnstr"](p,0,needle.pointer,3,n)==INVALID
                invalid+=1
            assert fns["strstr"](p,0,needle.pointer,3)==INVALID
            invalid+=1
            for op in OPS:
                if op=="strnstr":
                    assert fns[op](p,0,p,0,0)==INVALID
                    assert fns[op](p,0,missing.pointer,len(missing.data),0)==INVALID
                else:
                    assert fns[op](p,0,p,0)==INVALID
                    assert fns[op](p,0,missing.pointer,len(missing.data))==INVALID
                invalid+=2
            assert fns["strstr"](no_nul_hay.pointer,CAP,needle.pointer,3)==INVALID
            invalid+=1
        finally:
            guard.close()
            empty.close()
            needle.close()
            missing.close()
            no_nul_hay.close()
        # A compiled off-by-one in the outer scan omits the last legal offset.
        needle_text=b"ao_more:bool = compare.lt(ao_offset,ao_max)"
        assert source.count(needle_text)==1
        mutant=source.replace(needle_text,b"ao_more:bool = compare.lt(ao_offset,ao_max)\n  ao_one_bad:u64 = const() {\"value\":1}\n  ao_after_bad:u64 = int.add.wrap(ao_offset,ao_one_bad)\n  ao_less_bad:bool = compare.lt(ao_after_bad,ao_max)\n  ao_both_bad:bool = bool.and(ao_more,ao_less_bad)").replace(
            b"branch ao_more next(",b"branch ao_both_bad next(")
        neg=d/"mutant"
        neg.mkdir()
        mf,mb=build_hia(comp,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        hay=Guard(b"abc\0",True)
        nd=Guard(b"c\0",True)
        try:
            actual=mf["strnstr"](hay.pointer,4,nd.pointer,2,3)
            want=model("strnstr",hay.data,nd.data,3)
            assert actual==MASK and want==2
            assert all(r["strnstr"](hay.pointer,nd.pointer,3)-hay.pointer==want for r in refs)
        finally:
            hay.close()
            nd.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary bounded generic Linux substring search",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "original_function_extraction_sha256":csha,"original_references":creport,"build":build,
                "valid_rows_by_export":counts,"valid_rows":sum(counts.values()),
                "original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":stream.hexdigest(),
                "original_no_access_precedence_rows":precedence,"invalid_guard_rows":invalid,
                "guard_pages_and_readonly_inputs":True,"compiled_mutant_rejected":True,
                "mutant_object_sha256":mb["object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
