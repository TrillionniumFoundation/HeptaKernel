#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generic Linux string prefix/set membership with ordinary guarded HIA."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,extract,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_sized_strscpy_native_v1 import locked
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile

SOURCE=ROOT/"src/linux_string_set_v1.hepta"
OPS=("strspn","strcspn","strpbrk")
EXPORTS=["native_linux_"+x+"_v1" for x in OPS]
assert __debug__

def build_c(d):
    text=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    defs=[]
    for name in ("strchr","strpbrk"):
        at=text.index("char *"+name+"(")
        end=text.index("\n}",at)+2
        defs.append(text[at:end])
    defs.extend(extract(text,op) for op in OPS[:2])
    c=d/"original.c"
    c.write_text("#include <stddef.h>\n"+"".join("#define "+op+" original_"+op+"\n"
        for op in ("strchr",*OPS))+"\n".join(defs)+"\n")
    refs=[]
    reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,
            "-fsigned-char" if signed else "-funsigned-char",str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for op in OPS:
            f=getattr(lib,"original_"+op)
            f.argtypes=[P,P]
            f.restype=P if op=="strpbrk" else C.c_size_t
            fns[op]=f
        refs.append(fns)
        reports.append({"optimization":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def build_hia(comp,source,d):
    raw=run(str(comp),input=source,env={"PATH":""})
    assert raw and raw==run(str(comp),input=source,env={"PATH":""})
    sec=elf_sections(raw)
    abi=sec[".hia.abi"][1]
    assert abi[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",abi,8)==(1,3,320)
    records=[]
    for i,name in enumerate(EXPORTS):
        at=32+i*320
        kind,length,arity,typ,effects=struct.unpack_from("<5Q",abi,at)
        assert (kind,arity,typ,effects)==(2,2,1,10)
        assert abi[at+168:at+168+length].decode()==name
        assert struct.unpack_from("<2Q",abi,at+40)==(6,6)
        records.append({"name":name,"parameters":[6,6],"result":1,"effects":10})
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
    for op,name in zip(OPS,EXPORTS):
        f=getattr(lib,name)
        f.argtypes=[P,U,P,U]
        f.restype=U
        fns[op]=f
    return fns,{"object_bytes":len(raw),"object_sha256":sha(raw),"shared_sha256":sha(so.read_bytes()),
                "duplicate_native_build_byte_identical":True,"abi":records}

def model(op,a,b):
    end=a[:CAP].find(b"\0")
    if end==-1:
        return INVALID
    if end==0:
        return MASK if op=="strpbrk" else 0
    finish=b[:4096].find(b"\0")
    if finish==-1:
        return INVALID
    members=set(b[:finish])
    for i,x in enumerate(a[:end]):
        if (x in members)!=(op=="strspn"):
            return i
    return MASK if op=="strpbrk" else end

def check(fns,refs,op,a,b,end,pad):
    ga=Guard(a,end,pad)
    gb=Guard(b,not end,pad)
    try:
        actual=fns[op](ga.pointer,len(a),gb.pointer,len(b))
        values=[r[op](ga.pointer,gb.pointer) for r in refs]
        if op=="strpbrk":
            values=[v-ga.pointer if v else MASK for v in values]
        want=model(op,a,b)
        assert want!=INVALID
        assert actual==want and all(v==want for v in values),(op,a[:8].hex(),b[:8].hex(),actual,values,want)
        return actual
    finally:
        ga.close()
        gb.close()

def corpus():
    rng=random.Random(361224)
    for x in range(256):
        for y in range(256):
            for op in OPS:
                yield op,bytes([x,0,y]),bytes([y,0,x]),True,0
    for length in range(65):
        for point in range(length+1):
            a=b"a"*point+(b"x" if point<length else b"")+b"a"*max(0,length-point-1)+b"\0t"
            for b in (b"\0",b"a\0",b"x\0",b"ax\0",b"y\0",b"xx\0z"):
                for op in OPS:
                    yield op,a,b,True,0
    for n in (127,128,129,255,256,257,4095,4096,4097,65534,65535):
        for op in OPS:
            yield op,b"a"*(n-1)+b"x\0",b"a\0",True,0
            yield op,b"a"*(n-1)+b"x\0",b"x\0",False,0
    for op in OPS:
        # Last legal set byte and membership after many duplicates.
        yield op,b"xy\0",b"a"*4094+b"x\0",True,0
        yield op,bytes(range(1,256))+b"\0",bytes(range(255,0,-1))+b"\0",True,0
    for i in range(1200):
        a=rng.randbytes(rng.randrange(513))+b"\0"
        b=rng.randbytes(rng.randrange(65))+b"\0"
        yield OPS[i%3],a,b,bool(i%2),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        fns,build=build_hia(comp,source,d)
        refs,creport,csha=build_c(d)
        counts={op:0 for op in OPS}
        stream=hashlib.sha256()
        for row in corpus():
            v=check(fns,refs,*row)
            counts[row[0]]+=1
            stream.update(struct.pack("<Q",v))
        zero=Guard(b"\0",True)
        guard=Guard(b"",True)
        data=Guard(b"a\0",True)
        missing_input=Guard(b"a"*CAP,True)
        missing_set=Guard(b"a"*4096,True)
        precedence=invalid=0
        try:
            for op in OPS:
                expected=MASK if op=="strpbrk" else 0
                assert fns[op](zero.pointer,1,guard.base,0)==expected
                vals=[r[op](zero.pointer,guard.base) for r in refs]
                if op=="strpbrk": vals=[v-zero.pointer if v else MASK for v in vals]
                assert all(v==expected for v in vals)
                precedence+=1
                for a,b in ((guard,zero),(missing_input,zero),(data,guard),(data,missing_set)):
                    assert fns[op](a.pointer,len(a.data),b.pointer,len(b.data))==INVALID
                    invalid+=1
        finally:
            for g in (zero,guard,data,missing_input,missing_set):g.close()
        needle=b"i_span_stop:bool = bool.and(i_span,i_not_member)"
        assert source.count(needle)==1
        mutant=source.replace(needle,b"i_span_stop:bool = bool.and(i_span,i_member)")
        neg=d/"negative"
        neg.mkdir()
        mf,mb=build_hia(comp,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        a=Guard(b"ab\0",True)
        b=Guard(b"a\0",True)
        try:
            actual=mf["strspn"](a.pointer,3,b.pointer,2)
            want=model("strspn",a.data,b.data)
            assert actual==0 and want==1
            assert all(r["strspn"](a.pointer,b.pointer)==want for r in refs)
        finally:
            a.close()
            b.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary generic bounded C-string membership and prefix scanning",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,
                "original_function_extraction_sha256":csha,"original_references":creport,"build":build,
                "valid_rows_by_export":counts,"valid_rows":sum(counts.values()),"all_input_set_byte_pairs_per_export":65536,
                "original_c_comparisons":sum(counts.values())*len(refs),"original_no_access_precedence_rows":precedence,
                "invalid_missing_nul_rows":invalid,"guard_pages_and_readonly_inputs":True,"result_stream_sha256":stream.hexdigest(),
                "compiled_mutant_rejected":True,"mutant_object_sha256":mb["object_sha256"]}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
