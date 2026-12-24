#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact Linux sized_strscpy scalar and aligned-word buffer semantics."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,elf_sections,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_string_write_native_v1 import WriteGuard
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import tempfile

SOURCE=ROOT/"src/linux_sized_strscpy_v1.hepta"
BASE=ORIGINAL.parents[1]
WORD=BASE/"arch/x86/include/asm/word-at-a-time.h"
PART=BASE/"include/linux/wordpart.h"
WORD_SHA="37903b93b4c5ee33f529c2e7e6037d68bbf30e210836c1b8c2600b91afb3046c"
WORD_BLOB="422a47746657af80c0b9dc035e245affe862dbc8"
PART_SHA="1622fd72851be5e59a98553f5220dd6082bdf3cfecfca45230573cb9cd751391"
PART_BLOB="5a7b97bb7c956985162990ff9506789281bf1c60"
E2BIG=(-7)&MASK
EXPORTS=("native_linux_sized_strscpy_scalar_v1","native_linux_sized_strscpy_aligned_v1")
assert __debug__

def locked(path,digest,blob):
    raw=path.read_bytes()
    assert sha(raw)==digest
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob
    return raw.decode()

def build_c(directory):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    word=locked(WORD,WORD_SHA,WORD_BLOB)
    part=locked(PART,PART_SHA,PART_BLOB)
    # Keep only the pure 64-bit word arithmetic from the exact x86 header.
    # The kernel exception-table / DCACHE load implementation is not used
    # or compiled by these two ordinary C profiles.
    first=word.index("struct word_at_a_time {")
    last=word.index("\n#else\n",first)
    helper=word[first:last]+"\n#endif\n"
    repeat=next(line for line in part.splitlines() if line.startswith("#define REPEAT_BYTE(x)"))
    mask_start=raw.index("#ifdef __BIG_ENDIAN")
    fn_start=raw.index("ssize_t sized_strscpy(",mask_start)
    fn_end=raw.index("\n}",fn_start)+2
    definition=raw[mask_start:fn_end]
    c=directory/"original.c"
    c.write_text("""#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <errno.h>
#undef __BIG_ENDIAN
#define CONFIG_64BIT 1
#define IS_ENABLED(x) (x)
#define WARN_ON_ONCE(x) (x)
#define unlikely(x) (x)
#define __ffs(x) ((unsigned long)__builtin_ctzl(x))
#define sized_strscpy linux_original_sized_strscpy
static inline unsigned long read_word_at_a_time(const void *p) {
    return *(const unsigned long *)p;
}
"""+repeat+"\n"+helper+"\n"+definition+"\n")
    refs={}
    report=[]
    for variant,kmsan in (("scalar",1),("aligned",0)):
        refs[variant]=[]
        for opt in ("-O0","-O2"):
            so=directory/("original-"+variant+opt+".so")
            run("cc","-shared","-fPIC","-fno-builtin","-fno-strict-aliasing",opt,
                "-DCONFIG_KMSAN="+str(kmsan),str(c),"-o",str(so))
            lib=C.CDLL(str(so))
            f=lib.linux_original_sized_strscpy
            f.argtypes=[P,P,C.c_size_t]
            f.restype=C.c_ssize_t
            refs[variant].append(f)
            report.append({"profile":variant,"optimization":opt,"kmsan":kmsan,
                           "efficient_unaligned":False,"dcache_word_access":False,
                           "sha256":sha(so.read_bytes())})
    return refs,report,sha(c.read_bytes())

def build_hia(compiler,source,directory):
    obj=run(str(compiler),input=source,env={"PATH":""})
    assert obj and obj==run(str(compiler),input=source,env={"PATH":""})
    sections=elf_sections(obj)
    abi=sections[".hia.abi"][1]
    assert abi[:8]==b"HIALVW01" and struct.unpack_from("<QQQ",abi,8)==(1,2,320)
    records=[]
    for i,name in enumerate(EXPORTS):
        at=32+i*320
        kind,length,arity,typ,effects=struct.unpack_from("<5Q",abi,at)
        assert (kind,arity,typ,effects)==(2,3,1,14)
        assert abi[at+168:at+168+length].decode()==name
        assert struct.unpack_from("<3Q",abi,at+40)==(7,6,1)
        records.append({"name":name,"parameters":[7,6,1],"result":1,"effects":14})
    names=[]
    for off,info,other,idx,value,size in struct.iter_unpack("<IBBHQQ",sections[".symtab"][1]):
        if info>>4==1:
            assert idx and info&15==2 and size
            strings=sections[".strtab"][1]
            names.append(strings[off:strings.index(b"\0",off)].decode())
    assert sorted(names)==sorted(EXPORTS)
    p=directory/"strscpy.o"
    p.write_bytes(obj)
    so=directory/"strscpy.so"
    run("ld","-shared","-z","noexecstack",str(p),"-o",str(so))
    assert not run("nm","-u",str(so)).strip()
    assert b"NEEDED" not in run("readelf","-Wd",str(so))
    lib=C.CDLL(str(so))
    fns={}
    for mode,name in zip(("scalar","aligned"),EXPORTS):
        fn=getattr(lib,name)
        fn.argtypes=[P,U,P,U,U]
        fn.restype=U
        fns[mode]=fn
    return fns,{"object_bytes":len(obj),"object_sha256":sha(obj),"shared_sha256":sha(so.read_bytes()),
                "duplicate_native_build_byte_identical":True,"abi":records}

def oracle(mode,src,old,n):
    if n==0 or n>0x7fffffff:
        return E2BIG,old
    if n>CAP or n>len(src) or n>len(old):
        return INVALID,old
    z=src[:n].find(b"\0")
    if z==-1:
        return E2BIG,src[:n-1]+b"\0"+old[n:]
    end=((z//8)+1)*8 if mode=="aligned" and z<(n//8)*8 else z+1
    return z,src[:z]+b"\0"*(end-z)+old[end:]

def placement(length,mode,end,padding):
    if mode=="aligned":
        return (-length)%8 if end else 0
    return padding

def check_case(fns,refs,mode,src,old,n,end,padding):
    code,want=oracle(mode,src,old,n)
    dg=WriteGuard(old,end,placement(len(old),mode,end,padding))
    sg=Guard(src,not end,placement(len(src),mode,not end,padding))
    try:
        if mode=="aligned":
            assert dg.pointer%8==sg.pointer%8==0
        assert fns[mode](dg.pointer,len(old),sg.pointer,len(src),n)==code
        dg.check(want)
        for ref in refs[mode]:
            rd=WriteGuard(old,end,placement(len(old),mode,end,padding))
            try:
                assert ref(rd.pointer,sg.pointer,n)&MASK==code
                rd.check(want)
            finally:
                rd.close()
        return code,want
    finally:
        dg.close()
        sg.close()

def corpus():
    rng=random.Random(628124)
    for mode in ("scalar","aligned"):
        for n in range(41):
            for zero in range(n+1):
                for tail in (0,1,8):
                    src=bytes([0x81])*zero+(b"\0" if zero<n else b"")+bytes([0x01])*max(0,n-zero-1)+b"\xff"*tail
                    old=bytes([0x99])*(n+tail)
                    yield mode,src,old,n,True,0
        for n in (63,64,65,127,128,129,255,256,257,4095,4096,4097,65535,65536):
            for zero in (0,1,7,8,15,16,n-1,n):
                src=b"\x9d"*zero+(b"\0" if zero<n else b"")+b"\x01"*max(0,n-zero-1)
                old=b"\xa6"*n
                yield mode,src,old,n,True,0
                yield mode,src,old,n,False,0
        for i in range(1000):
            n=rng.randrange(513)
            tail=rng.randrange(16)
            src=rng.randbytes(n+tail)
            old=rng.randbytes(n+tail)
            yield mode,src,old,n,bool(i%2),i%8

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",type=Path,required=True)
    ap.add_argument("--report",type=Path,required=True)
    args=ap.parse_args()
    comp=args.compiler.resolve()
    assert sha(comp.read_bytes())==COMPILER_SHA
    source=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp)
        fns,build=build_hia(comp,source,d)
        refs,c_reports,c_sha=build_c(d)
        counts={"scalar":0,"aligned":0}
        return_counts={"success":0,"E2BIG":0}
        stream=hashlib.sha256()
        for row in corpus():
            code,output=check_case(fns,refs,*row)
            counts[row[0]]+=1
            return_counts["E2BIG" if code==E2BIG else "success"]+=1
            stream.update(struct.pack("<QQ",code,len(output)))
            stream.update(output)
        # Non-KMSAN C also selects the scalar loop for unaligned input
        # or output when efficient unaligned accesses are disabled.
        unaligned_non_kmsan=0
        for n in (1,7,8,9,15,16,17,31,32,63,64,65,4096):
            for z in sorted({0,min(1,n),min(7,n),n-1,n}):
                src=b"\xd1"*z+(b"\0" if z<n else b"")+b"\x01"*max(0,n-z-1)
                old=b"\x91"*n
                # Force at least the destination to be unaligned; its
                # placement is at the start with a one-byte prefix.
                dst=WriteGuard(old,False,1)
                sg=Guard(src,True)
                try:
                    assert dst.pointer%8==1
                    code,want=oracle("scalar",src,old,n)
                    assert fns["scalar"](dst.pointer,n,sg.pointer,n,n)==code
                    dst.check(want)
                    for ref in refs["aligned"]:
                        rd=WriteGuard(old,False,1)
                        try:
                            assert ref(rd.pointer,sg.pointer,n)&MASK==code
                            rd.check(want)
                        finally:
                            rd.close()
                    unaligned_non_kmsan+=1
                finally:
                    dst.close()
                    sg.close()
        guard=Guard(b"",True)
        error_precedence=0
        invalid_guard=0
        try:
            p=guard.base
            for mode in counts:
                for n in (0,1<<31,MASK):
                    assert fns[mode](p,0,p,0,n)==E2BIG
                    assert all((r(p,p,n)&MASK)==E2BIG for r in refs[mode])
                    error_precedence+=1
                for n in (1,CAP,CAP+1,0x7fffffff):
                    assert fns[mode](p,0,p,n,n)==INVALID
                    assert fns[mode](p,n,p,0,n)==INVALID
                    invalid_guard+=2
                assert fns[mode](p,CAP+1,p,CAP+1,CAP+1)==INVALID
                invalid_guard+=1
        finally:
            guard.close()
        unchanged=0
        for mode in counts:
            old=b"\xa8"*32
            dest=WriteGuard(old,True)
            src=Guard(b"\0"+b"\x02"*7,True)
            try:
                # Whole requested extent is required even if an early NUL is
                # captured. No original C claim for malformed capture.
                assert fns[mode](dest.pointer,len(old),src.pointer,8,9)==INVALID
                dest.check(old)
                unchanged+=1
                assert fns[mode](dest.pointer,0,src.pointer,8,8)==INVALID
                dest.check(old)
                unchanged+=1
            finally:
                dest.close()
                src.close()
        for mode in counts:
            old=b"\xa8"*(CAP+1)
            dest=WriteGuard(old,False)
            src=Guard(b"\0"+b"\x02"*CAP,False)
            try:
                assert fns[mode](dest.pointer,len(old),src.pointer,len(old),len(old))==INVALID
                dest.check(old)
                unchanged+=1
            finally:
                dest.close()
                src.close()
        # Compile a wrong aligned variant that fails to clear through the end
        # of the containing full word. Test exact visible destination bytes.
        needle=b"found__finish_index:u64 = select(found__word_hit,found__word_end,found__scalar_end)"
        assert source.count(needle)==1
        mutant=source.replace(needle,b"found__finish_index:u64 = select(found__word_hit,found__scalar_end,found__scalar_end)")
        neg=d/"negative"
        neg.mkdir()
        m,mb=build_hia(comp,mutant,neg)
        assert mb["object_sha256"]!=build["object_sha256"]
        src=Guard(b"a\0\x01\x01\x01\x01\x01\x01",True)
        dest=WriteGuard(b"\x91"*8,True)
        try:
            result=m["aligned"](dest.pointer,8,src.pointer,8,8)
            got=C.string_at(dest.pointer,8)
            rc,want=oracle("aligned",src.data,dest.data,8)
            assert result==rc==1 and got!=want and got==b"a\0"+b"\x91"*6
            dest.check(got)
            for ref in refs["aligned"]:
                rd=WriteGuard(b"\x91"*8,True)
                try:
                    assert ref(rd.pointer,src.pointer,8)==1
                    rd.check(want)
                finally:
                    rd.close()
        finally:
            dest.close()
            src.close()
        report={"status":"PASS","full_linux_acceptance":"HOLD",
                "scope":"ordinary x86-64 generic scalar and aligned-word sized_strscpy profiles",
                "source_sha256":sha(source),"compiler_sha256":COMPILER_SHA,
                "original_sha256":ORIGINAL_SHA,"original_git_blob":ORIGINAL_BLOB,
                "word_helper_sha256":WORD_SHA,"wordpart_sha256":PART_SHA,
                "original_function_extraction_sha256":c_sha,
                "original_references":c_reports,"build":build,
                "valid_rows_by_profile":counts,"return_counts":return_counts,
                "valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*2,"unaligned_non_kmsan_scalar_rows":unaligned_non_kmsan,
                "result_stream_sha256":stream.hexdigest(),"original_E2BIG_precedence_rows":error_precedence,
                "invalid_guard_rows":invalid_guard,"invalid_destination_unchanged_rows":unchanged,
                "compiled_mutant_rejected":True,"mutant_object_sha256":mb["object_sha256"],
                "guard_pages_and_exact_destination_with_canaries":True}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
