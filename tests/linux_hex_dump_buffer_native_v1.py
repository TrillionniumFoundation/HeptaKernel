#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare ordinary one-line hex buffer formatting to locked Linux C."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_hex_native_v1 as hexlib
import linux_ctype_native_v1 as ctype
import argparse,hashlib,json,random,re,struct,subprocess,tempfile
from pathlib import Path

SOURCE=ROOT/"src/linux_hex_dump_buffer_v1.hepta"
COMPILER_SHA=hexlib.COMPILER_SHA
assert __debug__

def cbuild(d):
    raw=locked(hexlib.ORIGINAL,hexlib.ORIGINAL_SHA,hexlib.ORIGINAL_BLOB)
    locked(hexlib.HEADER,hexlib.HEADER_SHA,hexlib.HEADER_BLOB)
    at=raw.index("int hex_dump_to_buffer(");end=raw.index("\n}",at)+2
    tables=[re.search(r'^const char '+n+r'\[\] = "[^"]+";',raw,re.M).group(0) for n in ("hex_asc","hex_asc_upper")]
    table=ctype.data_table()
    c=d/"original.c"
    c.write_text("""#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef unsigned long long u64;
#define is_power_of_2(n) ((unsigned long)(n) != 0 && (((unsigned long)(n) & ((unsigned long)(n)-1)) == 0))
#define get_unaligned(p) ({ __typeof__(*(p)) q; memcpy((void*)&q,(p),sizeof(q)); q; })
#define isascii(c) (((unsigned)(c)&~0x7fU)==0)
#define isprint(c) (original_ctype[(unsigned char)(c)]&0x97)
#define hex_dump_to_buffer original_hex_dump_to_buffer
#include <linux/hex.h>
"""+'static const unsigned char original_ctype[256]={'+','.join(str(x) for x in table)+'};\n'+"\n".join(tables)+raw[at:end]+"\n")
    shim=d/"linux";shim.mkdir();(shim/"types.h").write_text("#include <stdint.h>\ntypedef uint8_t u8;\n#define __must_check\n")
    refs=[];reports=[]
    for opt in ("-O0","-O2"):
        for char in ("-fsigned-char","-funsigned-char"):
            so=d/(f"ref{len(refs)}.so")
            # isprint uses _U|_L|_D|_P|_SP, here literal 0x97.
            run("cc","-shared","-fPIC","-fno-builtin",opt,char,"-I"+str(d),"-I"+str(hexlib.BASE/"include"),str(c),"-o",str(so))
            lib=C.CDLL(str(so));fn=lib.original_hex_dump_to_buffer
            fn.argtypes=[P,U,C.c_int,C.c_int,P,U,C.c_bool];fn.restype=C.c_int
            refs.append(fn);reports.append({"optimization":opt,"char_profile":char,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d,provider=None):
    provider=ctype.SOURCE.read_bytes() if provider is None else provider
    raw=native(comp,src);praw=native(comp,provider)
    caller=d/"dump.o";caller.write_bytes(raw);prov=d/"ctype.o";prov.write_bytes(praw)
    ap=d/"caller.abi";run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    assert caller.read_bytes()==raw
    records=abi_records(ap.read_bytes(),3)
    assert records==[{"kind":2,"name":"native_linux_hex_dump_to_buffer_v1","parameters":[7,6,1,1],"result":1,"effects":14},
                     {"kind":1,"name":"native_linux_isascii_v1","parameters":[1],"result":1,"effects":0},
                     {"kind":1,"name":"native_linux_isprint_v1","parameters":[1],"result":1,"effects":8}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_isascii_v1","native_linux_isprint_v1"]
    assert len(re.findall(r"\bR_X86_64_\w+",rel))==2
    missing=subprocess.run(["ld","-shared","--no-undefined",str(caller),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
    assert missing.returncode
    so=link(d,[caller,prov],"linked.so")
    lib=C.CDLL(str(so));fn=lib.native_linux_hex_dump_to_buffer_v1;fn.argtypes=[P,U,P,U,U,U];fn.restype=U
    return fn,{"caller_object_sha256":sha(raw),"provider_object_sha256":sha(praw),"shared_sha256":sha(so.read_bytes()),
               "actual_import_relocations":targets,"final_relocations":0,"abi":records,"missing_provider_refused":True}

def shape(rows,groups):return ((rows&0xffffffff)<<32)|(groups&0xffffffff)

def model(data,rows,groups,ascii,old):
    row=32 if rows==32 else 16;data=data[:row]
    group=groups if groups in (1,2,4,8) and len(data)%groups==0 else 1
    column=row*2+row//group+1
    if not old:return (column+len(data) if ascii else (group*2+1)*(len(data)//group)-1)&MASK,old
    if not data:return 0,b"\0"+old[1:]
    packed=b" ".join(data[i:i+group][::-1].hex().encode() for i in range(0,len(data),group))
    if ascii:packed=packed.ljust(column,b" ")+bytes(x if 32<=x<=126 else 46 for x in data)
    written=packed[:len(old)-1]+b"\0"
    return len(packed),written+old[len(written):]

def check(fn,refs,data,rows,groups,ascii,old,end,pad):
    ig=Guard(data,end);dg=WriteGuard(old,end,pad)
    try:
        rc,want=model(data,rows,groups,ascii,old)
        got=fn(dg.pointer,len(old),ig.pointer,len(data),shape(rows,groups),int(ascii))
        assert got==rc,(data,rows,groups,ascii,len(old),got,rc);dg.check(want)
        for ref in refs:
            cg=WriteGuard(old,end,pad)
            try:
                got=ref(ig.pointer,len(data),rows,groups,cg.pointer,len(old),ascii)&MASK
                assert got==rc,(data,rows,groups,ascii,len(old),got,rc)
                cg.check(want)
            finally:cg.close()
        return rc,want
    finally:ig.close();dg.close()

def corpus():
    rng=random.Random(24122527)
    data=bytes((i*37+11)&255 for i in range(64))
    for n in range(65):
        for row in (16,32,0,17,-1,2147483647):
            for group in (1,2,4,8,0,3,16,-1,-2147483648):
                for a in (False,True):
                    for cap in (0,1,2,3,4,7,8,9,16,17,32,48,49,64,65,97,129):
                        yield data[:n],row,group,a,b"\x91"*cap,bool((cap+n)%2),0
    for x in range(256):
        for g in (1,2,4,8):
            yield bytes([x])*g,32,g,True,b"\x91"*128,True,0
    for i in range(4096):
        n=rng.randrange(0,129);data=bytes(rng.randrange(256) for _ in range(n))
        cap=rng.randrange(0,200)
        yield data,rng.choice((16,32,48,-1)),rng.choice((1,2,4,8,3,0)),bool(i%2),b"\x91"*cap,bool(i%2),rng.randrange(0,8)

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fn,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        count=zero=trunc=0;stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fn,refs,*row);count+=1;zero+=int(len(row[4])==0)
            trunc+=int(rc>=len(row[4]));stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        dead=Guard(b"",True);dg=WriteGuard(b"\x91",True)
        try:
            assert fn(dead.base,0,dead.base,32,shape(32,1),1)==129
            assert fn(dg.pointer,1,dead.base,32,shape(32,1),1)==129;dg.check(b"\0")
            for r in refs:
                assert r(dead.base,32,32,1,dead.base,0,True)==129
                assert r(dead.base,32,32,1,dg.pointer,1,True)==129;dg.check(b"\0")
        finally:dead.close();dg.close()
        dg=WriteGuard(b"\x91"*65537,True);srcg=Guard(b"A",True)
        try:
            assert fn(dg.pointer,len(dg.data),srcg.pointer,1,shape(16,1),0)==INVALID;dg.check(dg.data)
        finally:dg.close();srcg.close()
        # Mutate the original nibble base for letters; this
        # changes actual machine code and exposes any untested a-f cases.
        nibble=b'letter_base:u64 = const() {"value":87}'
        assert src.count(nibble)==1
        md=d/"wrong-nibble";md.mkdir();mf,mb=hbuild(comp,src.replace(nibble,b'letter_base:u64 = const() {"value":88}'),md)
        assert mb["caller_object_sha256"]!=build["caller_object_sha256"] and mb["provider_object_sha256"]==build["provider_object_sha256"]
        g=Guard(b"\xab",True);dg=WriteGuard(b"\x91"*3,True)
        try:
            assert mf(dg.pointer,3,g.pointer,1,shape(16,1),0)==2;dg.check(b"bc\0")
            assert model(b"\xab",16,1,False,dg.data)[1]==b"ab\0"
        finally:g.close();dg.close()
        prov=ctype.SOURCE.read_bytes();table=ctype.data_table()
        word=int.from_bytes(table[64:72],"little")
        pn=f't8_9_word:u64 = const() {{"value":{word}}}'.encode()
        assert prov.count(pn)==1
        badprov=prov.replace(pn,f't8_9_word:u64 = const() {{"value":{word^(1<<8)}}}'.encode())
        pd=d/"wrong-provider";pd.mkdir();pf,pb=hbuild(comp,src,pd,badprov)
        assert pb["caller_object_sha256"]==build["caller_object_sha256"] and pb["provider_object_sha256"]!=build["provider_object_sha256"]
        g=Guard(b"A",True);dg=WriteGuard(b"\x91"*52,True)
        try:
            assert pf(dg.pointer,52,g.pointer,1,shape(16,1),1)==50
            wrong=C.string_at(dg.pointer,52)
            assert wrong==b"41"+b" "*47+b".\0\x91";dg.check(wrong)
            assert model(b"A",16,1,True,dg.data)[1]==b"41"+b" "*47+b"A\0\x91"
        finally:g.close();dg.close()
        report={"status":"PASS","scope":"ordinary bounded hex_dump_to_buffer little-endian profile, no logging",
            "full_linux_acceptance":"HOLD","source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,
            "original_sha256":hexlib.ORIGINAL_SHA,"header_sha256":hexlib.HEADER_SHA,
            "c_extraction_sha256":csha,"original_references":creports,"build":build,
            "valid_rows":count,"original_c_comparisons":count*len(refs),"zero_extent_rows":zero,"truncated_rows":trunc,
            "original_noaccess_controls":2,"invalid_unchanged_rows":1,"compiled_wrong_nibble_rejected":True,
            "wrong_nibble_object_sha256":mb["caller_object_sha256"],"compiled_wrong_ctype_provider_rejected":True,"wrong_ctype_provider_object_sha256":pb["provider_object_sha256"],"result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":count,"original_c_comparisons":count*len(refs),"truncated_rows":trunc}))
if __name__=="__main__":main()
