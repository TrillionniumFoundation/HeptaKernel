#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary exact Linux unsigned/signed scaled decimal text conversions."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_match_token_native_v1 as token
import linux_string_search_native_v1 as search
import linux_string_compare_native_v1 as strlen_provider
import linux_ctype_native_v1 as ctype
import argparse,hashlib,json,re,random,struct,subprocess,tempfile
from pathlib import Path
SOURCE=ROOT/"src/linux_kstrtodec64_v1.hepta";COMPILER_SHA=token.COMPILER_SHA
POW=ROOT/"tests/linux_reference/kstrtodec64_locked/lib/math/int_pow.c";POW_SHA="10275c5f460e7d053a46b1847d5bf4dc9ee01d2dd74bbff8b2d3e01197b668f3";POW_BLOB="0cf426e69bdaae6d26058fb19e5ddf1c3ad3421c"
OPS=("kstrtoudec64","kstrtodec64");EINVAL=(-22)&MASK;ERANGE=(-34)&MASK
assert __debug__

def cbuild(d):
    raw=locked(token.KSTR,token.KSTR_SHA,token.KSTR_BLOB);kh=locked(token.KSTR_H,token.KSTR_H_SHA,token.KSTR_H_BLOB)
    powraw=locked(POW,POW_SHA,POW_BLOB)
    locked(search.CTYPE,search.CTYPE_SHA,search.CTYPE_BLOB);locked(search.TABLE,search.TABLE_SHA,search.TABLE_BLOB)
    defs=[]
    for text,name,typ in ((powraw,"int_pow","u64 "),(raw,"_parse_integer_limit","unsigned int "),
                          (raw,"_kstrtoudec64","static int "),(raw,"kstrtoudec64","int "),(raw,"kstrtodec64","int ")):
        at=text.index(typ+name+"(");end=text.index("\n}",at)+2;defs.append(text[at:end])
    ov=re.search(r"^#define KSTRTOX_OVERFLOW\s+[^\n]+",kh,re.M).group(0)
    macros=[re.search(r"^#define _parse_integer"+str(i)+r"\(.*?\n[^\n]+",kh,re.M).group(0) for i in range(3)]
    c=d/"original.c";c.write_text("#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n#include <limits.h>\n#include <errno.h>\n#include <linux/ctype.h>\ntypedef unsigned long long u64;typedef long long s64;\n"
            "#define unlikely(x) (x)\n#define check_mul_overflow(a,b,r) __builtin_mul_overflow((a),(b),(r))\n#define check_add_overflow(a,b,r) __builtin_add_overflow((a),(b),(r))\n"
            +ov+"\n"+"\n".join(macros)+"\n#define PARSE_SEL(_1,_2,_3,_4,_5,NAME,...) NAME\n#define _parse_integer(...) PARSE_SEL(__VA_ARGS__,_parse_integer2,_parse_integer1,_parse_integer0)(__VA_ARGS__)\n"
            +"#define kstrtoudec64 original_kstrtoudec64\n#define kstrtodec64 original_kstrtodec64\n"+"\n".join(defs))
    shim=d/"linux";shim.mkdir();(shim/"compiler.h").write_text("/* no annotations */\n");(shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"ref{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(search.BASE/"include"),str(c),str(search.TABLE),"-o",str(so))
        lib=C.CDLL(str(so));refs.append({})
        for op in OPS:
            f=getattr(lib,"original_"+op);f.argtypes=[P,C.c_uint,P];f.restype=C.c_int;refs[-1][op]=f
        reports.append({"opt":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    raw=native(comp,src);providers=[native(comp,strlen_provider.LENGTH.read_bytes()),native(comp,ctype.SOURCE.read_bytes())]
    selected=json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v5.json").read_text())
    pins={r["module"]:r["object_sha256"] for r in selected["selected_modules"]}
    assert [sha(x) for x in providers]==[pins["linux_string_cstr_v1"],pins["linux_ctype_v1"]]
    caller=d/"caller.o";caller.write_bytes(raw);paths=[]
    for n,obj in zip(("length","ctype"),providers):
        p=d/(n+".o");p.write_bytes(obj);paths.append(p)
    ap=d/"caller.abi";run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),4)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[6,1,7],"result":1,"effects":14} for op in OPS]+[
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_isdigit_v1","parameters":[1],"result":1,"effects":0}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_strlen_v1"]+["native_linux_isdigit_v1"]*3 and len(re.findall(r"\bR_X86_64_\w+",rel))==4
    for omitted in paths:
        r=subprocess.run(["ld","-shared","--no-undefined",str(caller),*(str(x) for x in paths if x!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,[caller,*paths],"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,U,P,U];f.restype=U;fns[op]=f
    return fns,{"caller_object_sha256":sha(raw),"provider_object_sha256":[sha(x) for x in providers],
                "abi":records,"actual_import_relocations":targets,"missing_providers_refused":2,"linked_relocations":0,
                "linked_sha256":sha(so.read_bytes())}

def model(op,data,scale,old):
    if len(data)>4096 or b"\0" not in data:return INVALID,old
    scale&=0xffffffff
    text=data.split(b"\0",1)[0];negative=False
    if text.startswith(b"+"):text=text[1:]
    elif op==OPS[1] and text.startswith(b"-"):text=text[1:];negative=True
    whole=re.match(rb"[0-9]*",text).group(0);value=int(whole) if whole else 0
    if value>MASK:return ERANGE,old
    rest=text[len(whole):]
    if rest.startswith(b"."):rest=rest[1:]
    digits=re.match(rb"[0-9]*",rest).group(0);frac=digits[:scale]
    if frac:
        value=int((whole+frac) or b"0")
        if value>MASK:return ERANGE,old
    if not whole and not digits:return EINVAL,old
    rest=rest[len(digits):]
    if rest not in (b"",b"\n"):return EINVAL,old
    extra=scale-len(frac)
    if value:
        if extra>19:return ERANGE,old
        value*=10**extra
        if value>MASK:return ERANGE,old
    if op==OPS[1] and value>(1<<63 if negative else (1<<63)-1):return ERANGE,old
    if len(old)<8:return INVALID,old
    binary=((-value)&MASK if negative else value).to_bytes(8,"little")
    return 0,binary+old[8:]

def check(fns,refs,op,data,scale,old,end,pad):
    sg=Guard(data,end,pad);dg=WriteGuard(old,not end,pad)
    try:
        rc,want=model(op,data,scale,old);assert rc!=INVALID
        got=fns[op](sg.pointer,len(data),scale,dg.pointer,len(old))
        assert got==rc,(op,data[:64],scale,got,rc);dg.check(want)
        for gs in refs:
            rd=WriteGuard(old,not end,pad)
            try:
                got=gs[op](sg.pointer,scale&0xffffffff,rd.pointer)&MASK
                assert got==rc,(op,data[:64],scale,got,rc);rd.check(want)
            finally:rd.close()
        return rc,want
    finally:sg.close();dg.close()

def corpus():
    seed=(b"",b"+",b"-",b"0",b"00",b"-0",b"+0",b".",b".0",b".5",b"-.5",b"+.5",b"1.",b"1.2",b"123.45",
          b"-3.141592",b"1.234x",b"1.234\n",b"1.2.3",b"0x12",b"0000.0000",b" 1",b"1 ",b"1\n",b"1\n\n",
          b"18446744073709551615",b"18446744073709551616",b"18446744073709551616x",b"1844674407370955161.5",
          b"1844674407370955161.6x",b"1844674407370955161x",b"9223372036854775807",b"9223372036854775808",
          b"-9223372036854775808",b"-9223372036854775809",b"00000000000000000000000001",b"1\0ignored",b"\xff")
    scales=tuple(range(26))+(100,0xffffffff,1<<32,(1<<32)+3,(1<<63)+1)
    for raw in seed:
        for scale in scales:
            for op in OPS:yield op,raw+b"\0",scale,b"\x91"*12,True,0
    base=b"1844674407370955161.59x"
    for pos in range(len(base)):
        for x in range(256):
            raw=base[:pos]+bytes([x])+base[pos+1:]+b"\0"
            for op in OPS:yield op,raw,(pos+x)%25,b"\x91"*8,True,0
    rng=random.Random(24122538)
    for i in range(6000):
        whole=str(rng.getrandbits(i%70)).encode();frac=str(rng.getrandbits((i*7)%70)).encode()
        raw=rng.choice((whole+b"."+frac,b"."+frac,whole,rng.randbytes(i%48)))
        raw=rng.choice((b"+",b"-",b""))+raw+rng.choice((b"",b"\n",b"x",b"\0tail"))
        for op in OPS:yield op,raw+b"\0",rng.choice(scales),b"\x91"*(8+i%9),bool(i&1),i%8
    for n in (127,128,129,4094,4095):
        for scale in (0,1,19,20,0xffffffff):
            for raw in (b"0"*n,b"9"*n,b"."+b"0"*(n-1),b"."+b"9"*(n-1)):
                for op in OPS:yield op,raw+b"\0",scale,b"\x91"*8,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};codes={"0":0,"EINVAL":0,"ERANGE":0};stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fns,refs,*row);counts[row[0]]+=1;codes["0" if rc==0 else "EINVAL" if rc==EINVAL else "ERANGE"]+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        dead=Guard(b"",True)
        for op in OPS:
            for data,scale in ((b"x\0",0),(b"18446744073709551616x\0",1),(b"18446744073709551615\0",1)):
                g=Guard(data,True)
                try:
                    rc,_=model(op,data,scale,b"");assert rc in (EINVAL,ERANGE)
                    assert fns[op](g.pointer,len(data),scale,dead.base,0)==rc
                    assert all((r[op](g.pointer,scale,dead.base)&MASK)==rc for r in refs)
                finally:g.close()
        dead.close()
        invalid=0
        for op in OPS:
            for data,old in ((b"1",b"\x91"*8),(b"0"*4096+b"\0",b"\x91"*8),(b"1\0",b"\x91"*7)):
                sg=Guard(data,True);dg=WriteGuard(old,True)
                try:assert fns[op](sg.pointer,len(data),0,dg.pointer,len(old))==INVALID;dg.check(old);invalid+=1
                finally:sg.close();dg.close()
        needle=b'sc_room:bool = compare.lt(sc_frac,sc_scale)';assert src.count(needle)==1
        md=d/"wrong-scale";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'sc_room:bool = compare.le(sc_frac,sc_scale)'),md)
        assert mb["caller_object_sha256"]!=build["caller_object_sha256"] and mb["provider_object_sha256"]==build["provider_object_sha256"]
        g=Guard(b"1.23\0",True);dg=WriteGuard(b"\x91"*8,True)
        try:
            assert mf[OPS[0]](g.pointer,5,1,dg.pointer,8)==ERANGE;dg.check(dg.data)
            assert model(OPS[0],g.data,1,dg.data)[0]==0
            assert fns[OPS[0]](g.pointer,5,1,dg.pointer,8)==0;dg.check((12).to_bytes(8,"little"))
        finally:g.close();dg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary bounded scaled decimal conversion only","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":token.KSTR_SHA,"int_pow_sha256":POW_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":total,"original_c_comparisons":total*len(refs),"original_return_counts":codes,
                "original_no_result_access_controls":6,"malformed_unchanged_rows":invalid,
                "compiled_wrong_fraction_limit_rejected":True,"wrong_fraction_object_sha256":mb["caller_object_sha256"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs),"codes":codes}))
if __name__=="__main__":main()
