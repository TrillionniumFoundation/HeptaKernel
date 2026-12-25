#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native verification of bounded generic Linux memory fills and copy."""
from linux_string_native_v1 import (
    C, P, U, CAP, MASK, INVALID, Guard, PAGE, LIBC, sha, run, elf_sections,
    extract, ORIGINAL, ORIGINAL_SHA, ORIGINAL_BLOB, COMPILER_SHA, ROOT,
)
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import random
import struct
import tempfile

SOURCE = ROOT / "src/linux_string_write_v1.hepta"
OPS = ("memset","memset16","memset32","memset64","memcpy")
WIDTHS = {"memset":1,"memset16":2,"memset32":4,"memset64":8,"memcpy":1}
EXPORTS = ["native_linux_"+name+"_v1" for name in OPS]
assert __debug__

class WriteGuard(Guard):
    def __init__(self, data, at_end, padding=0):
        super().__init__(data,at_end,padding)
        assert LIBC.mprotect(self.start,self.room,mmap.PROT_READ|mmap.PROT_WRITE)==0
    def check(self,expect):
        assert len(expect)==len(self.data)
        at=self.pointer-self.start
        expected=self.before[:at]+expect+self.before[at+len(expect):]
        assert C.string_at(self.start,self.room)==expected
        self.before=expected

def build_hia(compiler,source,directory):
    first=run(str(compiler),input=source,env={"PATH":""})
    assert first==run(str(compiler),input=source,env={"PATH":""})
    sections=elf_sections(first)
    abi=sections[".hia.abi"][1]
    assert abi[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",abi,8)==(1,5,320)
    records=[]
    for i in range(5):
        at=32+320*i
        kind,length,arity,typ,effects=struct.unpack_from("<5Q",abi,at)
        name=abi[at+168:at+168+length].decode()
        params=list(struct.unpack_from("<"+"Q"*arity,abi,at+40))
        assert kind==2 and typ==1 and effects==(12 if i<4 else 14), (kind,typ,effects)
        assert name==EXPORTS[i] and params==([7,1,1] if i<4 else [7,6,1])
        records.append({"name":name,"parameters":params,"result":typ,"effects":effects})
    symbols=[]
    for k,info,other,shndx,v,size in struct.iter_unpack("<IBBHQQ",sections[".symtab"][1]):
        if info>>4==1:
            assert shndx and info&15==2 and size
            strings=sections[".strtab"][1]
            symbols.append(strings[k:strings.index(b"\0",k)].decode())
    assert sorted(symbols)==sorted(EXPORTS)
    obj=directory/"write.o"
    obj.write_bytes(first)
    so=directory/"write.so"
    run("ld","-shared","-z","noexecstack",str(obj),"-o",str(so))
    assert b"NEEDED" not in run("readelf","-Wd",str(so))
    assert not run("nm","-u",str(so)).strip()
    lib=C.CDLL(str(so))
    fns={}
    for name,export in zip(OPS,EXPORTS):
        fn=getattr(lib,export)
        fn.argtypes=[P,U,P,U,U] if name=="memcpy" else [P,U,U,U]
        fn.restype=U
        fns[name]=fn
    return fns,{"object_bytes":len(first),"object_sha256":sha(first),"shared_sha256":sha(so.read_bytes()),
                "abi":records,"duplicate_native_build_byte_identical":True}

def build_c(directory):
    raw=ORIGINAL.read_bytes()
    assert sha(raw)==ORIGINAL_SHA
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==ORIGINAL_BLOB
    text=raw.decode()
    prefix="#include <stdint.h>\n#include <stddef.h>\n"+"".join(
        "#define "+name+" linux_original_"+name+"\n" for name in OPS)
    c=directory/"original.c"
    c.write_text(prefix+"\n".join(extract(text,name) for name in OPS))
    refs=[]
    reports=[]
    for opt in ("-O0","-O2"):
        so=directory/("original"+str(len(refs))+".so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,str(c),"-o",str(so))
        lib=C.CDLL(str(so))
        fns={}
        for name in OPS:
            fn=getattr(lib,"linux_original_"+name)
            width=WIDTHS[name]
            typ={"memset":C.c_int,"memset16":C.c_uint16,"memset32":C.c_uint32,
                 "memset64":C.c_uint64,"memcpy":P}[name]
            fn.argtypes=[P,typ,C.c_size_t]
            fn.restype=P
            fns[name]=fn
        refs.append(fns)
        reports.append({"optimization":opt,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def expected(name,old,src,val,count):
    width=WIDTHS[name]
    if name=="memcpy":
        prefix=src[:count]
    else:
        prefix=(val&((1<<(width*8))-1)).to_bytes(width,"little")*count
    return prefix+old[len(prefix):]

def check_case(fns,refs,name,old,src,val,count,end,pad):
    want=expected(name,old,src,val,count)
    dst=WriteGuard(old,end,pad)
    source=Guard(src,not end,pad) if name=="memcpy" else None
    try:
        if name=="memcpy":
            result=fns[name](dst.pointer,len(old),source.pointer,len(src),count)
        else:
            result=fns[name](dst.pointer,len(old),val,count)
        assert result==0
        dst.check(want)
        for ref in refs:
            other=WriteGuard(old,end,pad)
            try:
                arg=source.pointer if source else val
                assert ref[name](other.pointer,arg,count)==other.pointer
                other.check(want)
            finally:
                other.close()
        return want
    finally:
        dst.close()
        if source: source.close()

def corpus():
    rng=random.Random(24122026)
    values=(0,1,0x80,0xff,0x100,0x7f00e501,0xdeadbeef12345678,MASK)
    for name in OPS:
        w=WIDTHS[name]
        for count in range(33):
            for tail in (0,1,5):
                for val in values:
                    length=(count+tail)*w
                    old=rng.randbytes(length)
                    src=rng.randbytes(length)
                    yield name,old,src,val,count,True,0
        for length in (63,64,65,127,128,129,511,512,513,4095,4096,4097,65535,65536):
            n=length//w
            for end in (False,True):
                old=rng.randbytes(n*w)
                src=rng.randbytes(n*w)
                yield name,old,src,values[length%len(values)],n,end,0
        for i in range(250):
            length=rng.randrange(513)
            n=rng.randrange(length+1)
            padding=w*(i%8)
            yield name,rng.randbytes(length*w),rng.randbytes(length*w),rng.getrandbits(64),n,bool(i%2),padding

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args()
    compiler=args.compiler.resolve()
    assert sha(compiler.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp)
        fns,build=build_hia(compiler,src,d)
        refs,reports,csha=build_c(d)
        counts={x:0 for x in OPS}
        stream=hashlib.sha256()
        for case in corpus():
            got=check_case(fns,refs,*case)
            stream.update(struct.pack("<Q",len(got)))
            stream.update(got)
            counts[case[0]]+=1
        guard=Guard(b"",True)
        invalid=0
        empty=0
        try:
            p=guard.base
            for name in OPS:
                width=WIDTHS[name]
                cap=CAP//width
                for n in (1,cap,cap+1,MASK):
                    if name=="memcpy":
                        assert fns[name](p,0,p,n,n)==INVALID
                        assert fns[name](p,n,p,0,n)==INVALID
                        invalid+=2
                    else:
                        assert fns[name](p,0,MASK,n)==INVALID
                        invalid+=1
                for n in (cap+1,1<<63,MASK):
                    if name=="memcpy":
                        assert fns[name](p,n,p,n,n)==INVALID
                    else:
                        assert fns[name](p,CAP,MASK,n)==INVALID
                    invalid+=1
                assert (fns[name](p,0,p,0,0) if name=="memcpy" else fns[name](p,0,MASK,0))==0
                empty+=1
        finally:
            guard.close()
        untouched=0
        for name in OPS:
            width=WIDTHS[name]
            old=b"\x91"*16
            dst=WriteGuard(old,True)
            source=Guard(b"\x71"*8,True)
            try:
                if name=="memcpy":
                    assert fns[name](dst.pointer,16,source.pointer,8,9)==INVALID
                else:
                    assert fns[name](dst.pointer,16,MASK,16//width+1)==INVALID
                dst.check(old)
                untouched+=1
            finally:
                dst.close()
                source.close()
        # Count cap is distinct from view capacity; an otherwise usable view
        # larger than the cap must remain unchanged, including its prefix.
        cap_refusals=0
        for name in OPS:
            width=WIDTHS[name]
            old=b"\x5b"*(CAP+width)
            dst=WriteGuard(old,True)
            source=Guard(b"\x71"*(CAP+width),True)
            try:
                n=CAP//width+1
                code=(fns[name](dst.pointer,len(old),source.pointer,len(old),n)
                      if name=="memcpy" else fns[name](dst.pointer,len(old),MASK,n))
                assert code==INVALID
                dst.check(old)
                cap_refusals+=1
            finally:
                dst.close()
                source.close()
        neg=d/"mutant"
        neg.mkdir()
        old=b"octet:u8 = int.cast(shifted)"
        assert src.count(old)==1
        mutant=src.replace(old,b"octet:u8 = int.cast(s_value)")
        mf,mb=build_hia(compiler,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        # Compare native wrong bytes directly; ref and independent Python oracle
        # remain identical to the unmodified test. Preserve guard validity.
        dst=WriteGuard(b"\xff"*8,True)
        try:
            assert mf["memset16"](dst.pointer,8,0xab12,2)==0
            wrong=C.string_at(dst.pointer,8)
            want=expected("memset16",b"\xff"*8,b"",0xab12,2)
            assert wrong!=want and wrong==b"\x12"*4+b"\xff"*4
            for ref in refs:
                expected_dst=WriteGuard(b"\xff"*8,True)
                try:
                    assert ref["memset16"](expected_dst.pointer,0xab12,2)==expected_dst.pointer
                    expected_dst.check(want)
                finally:
                    expected_dst.close()
            dst.check(wrong)
        finally:
            dst.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary x86-64 generic bounded write and disjoint-copy",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,
                "original_sha256":ORIGINAL_SHA,"original_git_blob":ORIGINAL_BLOB,
                "original_function_extraction_sha256":csha,"original_references":reports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "result_stream_sha256":stream.hexdigest(),"invalid_guard_rows":invalid,"invalid_destination_unchanged_rows":untouched,
                "capacity_refusals_unchanged_rows":cap_refusals,"zero_extent_inaccessible_pointer_rows":empty,"compiled_mutant_rejected":True,
                "mutant_object_sha256":mb["object_sha256"],"guard_pages_and_unchanged_canaries":True}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
