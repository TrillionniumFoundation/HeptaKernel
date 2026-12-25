#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay original Linux string.c, the HIA object, and a separate Python oracle."""
import argparse
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_string_v1.hepta"
ORIGINAL = ROOT / "tests/linux_reference/string_locked/lib/string.c"
COMPILER_SHA = "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
ORIGINAL_SHA = "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
ORIGINAL_BLOB = "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c"
MASK = (1 << 64) - 1
INVALID = 1 << 63
CAP = 65536
OPS = ("strnlen", "memchr", "memchr_inv", "memcmp")
EXPORTS = ["native_linux_" + name + "_v1" for name in OPS]
PAGE = mmap.PAGESIZE
P = C.c_void_p
U = C.c_uint64
LIBC = C.CDLL(None, use_errno=True)
LIBC.mprotect.argtypes = [P, C.c_size_t, C.c_int]
LIBC.mprotect.restype = C.c_int
assert __debug__

def sha(data):
    return hashlib.sha256(data).hexdigest()

def run(*args, **kw):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=90, **kw).stdout

def extract(raw, name):
    # Exact function body and signature (not a rewritten reference or libc implementation).
    matches = list(re.finditer(r"^(?:static |__visible )?(?:size_t |int |void \*)" + name
                               + r"\([^\n]*\)\n\{", raw, flags=re.M))
    assert len(matches) == 1, name
    start = matches[0].start()
    end = raw.index("\n}", start) + 2
    return raw[start:end] + "\n"

def original_c():
    raw = ORIGINAL.read_bytes()
    assert sha(raw) == ORIGINAL_SHA
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == ORIGINAL_BLOB
    text = raw.decode()
    c = """#include <stdint.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint64_t u64;
#define __visible
#define BITS_PER_LONG 64
#define strnlen linux_original_strnlen
#define memchr linux_original_memchr
#define memchr_inv linux_original_memchr_inv
#define memcmp linux_original_memcmp
#define get_unaligned(p) ({ __typeof__(*(p)) t; __builtin_memcpy((void *)&t,(p),sizeof(t)); t; })
"""
    return c + "\n".join(extract(text, f) for f in
                           ("strnlen", "memchr", "check_bytes8", "memchr_inv", "memcmp"))

def elf_sections(raw):
    assert raw[:7] == b"\x7fELF\x02\x01\x01"
    assert struct.unpack_from("<HH", raw, 16) == (1, 62)
    at = struct.unpack_from("<Q", raw, 40)[0]
    width,n,st = struct.unpack_from("<HHH", raw, 58)
    assert width == 64 and at+64*n <= len(raw) and st < n
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, at+64*i) for i in range(n)]
    off,size = rows[st][4:6]
    names = raw[off:off+size]
    sections = {}
    for r in rows:
        ix = r[0]
        name = names[ix:names.index(b"\0",ix)].decode()
        off,size = r[4:6]
        assert off + size <= len(raw)
        assert r[1] not in (4,9) or size == 0  # no relocations
        assert name not in sections
        sections[name] = (r,raw[off:off+size])
    return sections

def validate_object(raw):
    sections = elf_sections(raw)
    assert sections[".text"][0][2] == 6 and sections[".text"][1]
    abi = sections[".hia.abi"][1]
    assert abi[:8] == b"HIALVW01"
    assert struct.unpack_from("<QQQ",abi,8) == (1,4,320)
    records = []
    for i in range(4):
        pos = 32 + i * 320
        kind,length,arity,typ,effects = struct.unpack_from("<5Q",abi,pos)
        name = abi[pos+168:pos+168+length].decode()
        params = list(struct.unpack_from("<"+"Q"*arity,abi,pos+40))
        assert kind == 2 and typ == 1 and effects == 10, (kind,typ,effects)
        assert name == EXPORTS[i]
        assert params == [[6,1],[6,1,1],[6,1,1],[6,6,1]][i]
        records.append({"name":name,"parameters":params,"result":typ,"effects":effects})
    symtab = sections[".symtab"][1]
    strings = sections[".strtab"][1]
    found = []
    for name,info,other,shndx,value,size in struct.iter_unpack("<IBBHQQ",symtab):
        if info >> 4 == 1:
            assert shndx != 0 and info & 15 == 2 and size > 0
            found.append(strings[name:strings.index(b"\0",name)].decode())
    assert sorted(found) == sorted(EXPORTS)
    return records

def compile_hia(compiler, source, directory, validate=True):
    raw = run(str(compiler), input=source, env={"PATH":""})
    second = run(str(compiler), input=source, env={"PATH":""})
    assert raw == second and raw
    if validate:
        records = validate_object(raw)
    else:
        records = []
    obj = directory / "candidate.o"
    obj.write_bytes(raw)
    so = directory / "candidate.so"
    run("ld","-shared","-z","noexecstack",str(obj),"-o",str(so))
    assert b"NEEDED" not in run("readelf","-Wd",str(so))
    assert not run("nm","-u",str(so)).strip()
    lib = C.CDLL(str(so))
    funcs = {}
    for name, export in zip(OPS, EXPORTS):
        fn = getattr(lib, export)
        fn.argtypes = {"strnlen":[P,U,U],"memchr":[P,U,U,U],
                       "memchr_inv":[P,U,U,U],"memcmp":[P,U,P,U,U]}[name]
        fn.restype = U
        funcs[name] = fn
    return funcs, {"object_bytes":len(raw),"object_sha256":sha(raw),
                   "shared_sha256":sha(so.read_bytes()),"abi":records,
                   "duplicate_native_build_byte_identical":True}

def c_references(directory):
    c = directory / "original.c"
    c.write_text(original_c())
    refs = []
    reports = []
    for opt, fast in (("-O0", False),("-O2",False),("-O2",True)):
        so = directory / ("original"+str(len(refs))+".so")
        flags = ["-DCONFIG_ARCH_HAS_FAST_MULTIPLIER","-DCONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS"] if fast else []
        run("cc","-shared","-fPIC","-fno-builtin","-fno-strict-aliasing",opt,*flags,str(c),"-o",str(so))
        lib = C.CDLL(str(so))
        fns = {}
        for name in OPS:
            fn = getattr(lib,"linux_original_"+name)
            fn.argtypes = {"strnlen":[P,C.c_size_t],"memchr":[P,C.c_int,C.c_size_t],
                           "memchr_inv":[P,C.c_int,C.c_size_t],"memcmp":[P,P,C.c_size_t]}[name]
            fn.restype = {"strnlen":C.c_size_t,"memchr":P,"memchr_inv":P,"memcmp":C.c_int}[name]
            fns[name] = fn
        refs.append(fns)
        reports.append({"optimization":opt,"fast_multiplier_and_unaligned":fast,
                        "sha256":sha(so.read_bytes())})
    return refs, reports, sha(c.read_bytes())

class Guard:
    def __init__(self, data, at_end, padding=0):
        room = max(PAGE, ((len(data)+padding+PAGE-1)//PAGE)*PAGE)
        self.mm = mmap.mmap(-1, room+2*PAGE, prot=mmap.PROT_READ|mmap.PROT_WRITE)
        self.base = C.addressof(C.c_char.from_buffer(self.mm))
        self.room = room
        self.start = self.base + PAGE
        self.pointer = self.start+room-len(data)-padding if at_end else self.start+padding
        self.data = data
        C.memset(self.start, 0xa5, room)
        if data:
            C.memmove(self.pointer,data,len(data))
        self.before = C.string_at(self.start,room)
        assert LIBC.mprotect(self.base,PAGE,0) == 0
        assert LIBC.mprotect(self.start+room,PAGE,0) == 0
        assert LIBC.mprotect(self.start,room,mmap.PROT_READ) == 0
    def close(self):
        assert self.before == C.string_at(self.start,self.room)
        self.mm.close()

def oracle(name,a,b,c,n):
    if name == "strnlen":
        pos = a[:n].find(b"\0")
        return n if pos == -1 else pos
    if name in ("memchr","memchr_inv"):
        return next((i for i,x in enumerate(a[:n]) if (x == (c & 255)) == (name == "memchr")),MASK)
    return next(((x-y)&MASK for x,y in zip(a[:n],b[:n]) if x != y),0)

def check_case(fns, refs, name, a, b, c, n, at_end, pad=0):
    ga = Guard(a,at_end,pad)
    gb = Guard(b,not at_end,pad) if name=="memcmp" else None
    try:
        fp = fns[name]
        cv = C.c_int(c & 0xffffffff).value
        if name == "strnlen":
            native = fp(ga.pointer,len(a),n)
            vals = [r[name](ga.pointer,n) for r in refs]
        elif name == "memcmp":
            native = fp(ga.pointer,len(a),gb.pointer,len(b),n)
            vals = [r[name](ga.pointer,gb.pointer,n)&MASK for r in refs]
        else:
            native = fp(ga.pointer,len(a),c,n)
            vals = [r[name](ga.pointer,cv,n) for r in refs]
            vals = [(v-ga.pointer) if v else MASK for v in vals]
        expected = oracle(name,a,b,c,n)
        assert native == expected and all(v==expected for v in vals), (
            name,len(a),len(b),c,n,native,vals,expected)
        return native
    finally:
        ga.close()
        if gb: gb.close()

def corpus():
    rng = random.Random(25461224)
    for size in range(35):
        for stop in range(size+1):
            a = b"\x81"*stop+b"\0"*(stop<size)+b"\x8b"*max(0,size-stop-1)
            for n in sorted({0,stop,min(size,stop+1),size}):
                yield "strnlen",a,b"",0,n,True,0
                yield "memchr",a,b"",0,n,True,0
                yield "memchr_inv",a,b"",0x81,n,True,0
                rhs = bytearray(a)
                if stop<size: rhs[stop] ^= 0x80
                yield "memcmp",a,bytes(rhs),0,n,True,0
    for val in range(256):
        for pos in (0,1,7,8,15,16,17,31):
            raw = bytes([(val+1)&255])*pos+bytes([val])+bytes([(val+1)&255])*(31-pos)
            for high in (0,1<<32,0xffffffffffffff00):
                c=high|val
                yield "memchr",raw,b"",c,32,True,0
                yield "memchr_inv",raw,b"",c,32,True,0
            a = bytes([val])*32
            b = a[:pos]+bytes([(val+127)&255])+a[pos+1:]
            yield "memcmp",a,b,0,32,True,0
    for size in (63,64,65,127,128,129,255,256,257,4095,4096,4097,65535,65536):
        for name in OPS:
            a=b"\x91"*(size-1)+b"\0"
            b=b"\x91"*size
            yield name,a,b,0x91 if name=="memchr_inv" else 0,size,True,0
            yield name,a,b,0x91 if name=="memchr_inv" else 0,size,False,0
    for i in range(600):
        size = rng.randrange(513)
        n = rng.randrange(size+1)
        a = rng.randbytes(size)
        b = a if i%3==0 else rng.randbytes(size)
        yield OPS[i%4],a,b,rng.getrandbits(64),n,bool(i&1),i%8

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler",type=Path,required=True)
    ap.add_argument("--report",type=Path,required=True)
    args = ap.parse_args()
    compiler = args.compiler.resolve()
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    source = SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as name:
        d = Path(name)
        fns, build = compile_hia(compiler,source,d)
        refs, ref_reports, extracted_sha = c_references(d)
        counts={name:0 for name in OPS}
        digest=hashlib.sha256()
        for row in corpus():
            result=check_case(fns,refs,*row)
            digest.update(struct.pack("<Q",result))
            counts[row[0]] += 1
        # Read-only arguments can refer to the same or overlapping storage.
        alias_rows=0
        for size in (0,1,7,8,16,17,31,64,255):
            raw=bytes((i*47+19)&255 for i in range(size))
            guard=Guard(raw,True)
            try:
                for shift in sorted({0,min(1,size),size//2,size}):
                    n=size-shift
                    value=fns["memcmp"](guard.pointer,size,guard.pointer+shift,n,n)
                    expected=oracle("memcmp",raw,raw[shift:],0,n)
                    assert value==expected
                    assert all((r["memcmp"](guard.pointer,guard.pointer+shift,n)&MASK)==expected for r in refs)
                    alias_rows+=1
            finally:
                guard.close()
        # All arguments point into inaccessible memory. Zero-length operations must
        # perform no load. Invalid extents and capacity must be refused before load.
        g=Guard(b"",True)
        invalid=0
        try:
            p=g.base
            for n in (1,65536,65537,MASK):
                assert fns["strnlen"](p,0,n)==INVALID
                assert fns["memchr"](p,0,0,n)==INVALID
                assert fns["memchr_inv"](p,0,0,n)==INVALID
                assert fns["memcmp"](p,0,p,n,n)==INVALID
                assert fns["memcmp"](p,n,p,0,n)==INVALID
                invalid+=5
            for n in (65537,MASK):
                assert fns["strnlen"](p,n,n)==INVALID
                assert fns["memchr"](p,n,255,n)==INVALID
                assert fns["memchr_inv"](p,n,255,n)==INVALID
                assert fns["memcmp"](p,n,p,n,n)==INVALID
                invalid+=4
            assert fns["strnlen"](p,0,0)==0
            assert fns["memchr"](p,0,255,0)==MASK
            assert fns["memchr_inv"](p,0,255,0)==MASK
            assert fns["memcmp"](p,0,p,0,0)==0
        finally:
            g.close()
        negdir=d/"negative"
        negdir.mkdir()
        # Compile actual changed machine code; a deliberately inverted first-match
        # check must disagree with the independent original and Python oracle.
        needle=b"hit:bool = bool.or(forward_hit,inverse_hit)"
        assert source.count(needle)==1
        mutant = source.replace(needle,b"hit:bool = bool.and(forward_hit,inverse_hit)")
        mf, mutant_build = compile_hia(compiler,mutant,negdir)
        assert mutant_build["object_sha256"]!=build["object_sha256"]
        caught=False
        try:
            check_case(mf,refs,"memchr",b"abc",b"",ord("a"),3,True)
        except AssertionError:
            caught=True
        assert caught
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary x86-64 generic lib/string.c bounded read-only API",
                "compiler_sha256":COMPILER_SHA,"source_sha256":sha(source),"original_sha256":ORIGINAL_SHA,
                "original_git_blob":ORIGINAL_BLOB,"original_function_extraction_sha256":extracted_sha,
                "build":build,"original_references":ref_reports,"valid_rows_by_export":counts,
                "valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),
                "result_stream_sha256":digest.hexdigest(),"invalid_guard_rows":invalid,"overlapping_read_view_rows":alias_rows,
                "zero_extent_inaccessible_pointer_rows":4,"compiled_mutant_rejected":caught,
                "mutant_object_sha256":mutant_build["object_sha256"],"guard_pages_and_readonly_input":True}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))

if __name__=="__main__":
    main()
