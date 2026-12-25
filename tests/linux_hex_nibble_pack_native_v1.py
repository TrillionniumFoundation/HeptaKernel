#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary original hex.h lower/upper nibble and byte pack profiles."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_hex_native_v1 as hexlib
import argparse,hashlib,json,re,random,struct,tempfile
from pathlib import Path
SOURCE=ROOT/"src/linux_hex_nibble_pack_v1.hepta";COMPILER_SHA=hexlib.COMPILER_SHA
OPS=("hex_nibble_lower","hex_nibble_upper","hex_byte_pack","hex_byte_pack_upper")
assert __debug__

def cbuild(d):
    raw=locked(hexlib.ORIGINAL,hexlib.ORIGINAL_SHA,hexlib.ORIGINAL_BLOB);locked(hexlib.HEADER,hexlib.HEADER_SHA,hexlib.HEADER_BLOB)
    tables=[re.search(r'^const char '+n+r'\[\] = "[^"]+";',raw,re.M).group(0) for n in ("hex_asc","hex_asc_upper")]
    c=d/"original.c";c.write_text("#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n#include <linux/hex.h>\n"+"\n".join(tables)+'''
unsigned char original_lower(uint64_t x){return hex_asc_lo(x);}
unsigned char original_upper(uint64_t x){return hex_asc_upper_lo(x);}
char *original_pack(char *b,u8 x){return hex_byte_pack(b,x);}
char *original_pack_upper(char *b,u8 x){return hex_byte_pack_upper(b,x);}
''')
    shim=d/"linux";shim.mkdir();(shim/"types.h").write_text("#include <stdint.h>\n#include <stdbool.h>\ntypedef uint8_t u8;\n#define __must_check\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"ref{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(hexlib.BASE/"include"),str(c),"-o",str(so))
        lib=C.CDLL(str(so));fs=(lib.original_lower,lib.original_upper,lib.original_pack,lib.original_pack_upper)
        for i,f in enumerate(fs):
            f.argtypes=[U] if i<2 else [P,C.c_uint8];f.restype=C.c_uint8 if i<2 else P
        refs.append(dict(zip(OPS,fs)));reports.append({"opt":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    raw=native(comp,src);sec=elf_sections(raw);records=abi_records(sec[".hia.abi"][1],4)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[1] if i<2 else [7,1],"result":1,"effects":0 if i<2 else 12} for i,op in enumerate(OPS)]
    p=d/"pack.o";p.write_bytes(raw);assert not re.findall(r"\bR_X86_64_\w+",run("readelf","-Wr",str(p)).decode())
    so=link(d,[p],"linked.so");lib=C.CDLL(str(so));fns={}
    for i,op in enumerate(OPS):
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[U] if i<2 else [P,U,U];f.restype=U;fns[op]=f
    return fns,{"object_sha256":sha(raw),"abi":records,"linked_relocations":0,"linked_sha256":sha(so.read_bytes())}

def corpus():
    for x in range(256):
        for alias in (0,1<<8,1<<32,1<<63,0xffffffffffffff00):
            raw=x|alias
            for op in OPS[:2]:yield op,raw,b"",True,0
            for cap in (2,3,4,17):
                for op in OPS[2:]:yield op,raw,b"\x91"*cap,bool(cap%2),0
    rng=random.Random(24122539)
    for i in range(4096):
        raw=rng.getrandbits(64)
        for op in OPS:yield op,raw,b"\x91"*(2+i%17) if op in OPS[2:] else b"",bool(i&1),i%8

def check(fns,refs,op,raw,old,end,pad):
    if op in OPS[:2]:
        want=(b"0123456789abcdef" if op==OPS[0] else b"0123456789ABCDEF")[raw&15]
        assert fns[op](raw)==want and all(r[op](raw)==want for r in refs)
        return want,b""
    text=f"{raw&255:02x}".encode()
    if op==OPS[3]:text=text.upper()
    want=text+old[2:];dg=WriteGuard(old,end,pad)
    try:
        assert fns[op](dg.pointer,len(old),raw)==2;dg.check(want)
        for r in refs:
            rd=WriteGuard(old,end,pad)
            try:assert r[op](rd.pointer,raw&255)==rd.pointer+2;rd.check(want)
            finally:rd.close()
        return 2,want
    finally:dg.close()

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fns,refs,*row);counts[row[0]]+=1;stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        invalid=0
        for op in OPS[2:]:
            for n in (0,1):
                dg=WriteGuard(b"\x91"*n,True)
                try:assert fns[op](dg.pointer,n,MASK)==INVALID;dg.check(dg.data);invalid+=1
                finally:dg.close()
        needle=b'uppercase:u64 = const() {"value":55}';assert src.count(needle)==1
        md=d/"wrong-upper";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'uppercase:u64 = const() {"value":56}'),md)
        assert mb["object_sha256"]!=build["object_sha256"]
        dg=WriteGuard(b"\x91"*2,True)
        try:
            assert mf[OPS[1]](15)==ord("G") and all(r[OPS[1]](15)==ord("F") for r in refs)
            assert mf[OPS[3]](dg.pointer,2,0xff)==2;dg.check(b"GG")
        finally:dg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary original lowercase/uppercase hex table nibble and byte pack helpers","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":hexlib.ORIGINAL_SHA,"header_sha256":hexlib.HEADER_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":total,"original_c_comparisons":total*len(refs),"malformed_unchanged_rows":invalid,
                "compiled_wrong_uppercase_rejected":True,"wrong_upper_object_sha256":mb["object_sha256"],"result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs)}))
if __name__=="__main__":main()
