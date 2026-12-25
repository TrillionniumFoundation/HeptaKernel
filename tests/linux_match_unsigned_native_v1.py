#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact unsigned parser substring wrappers using existing native providers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,extract
from linux_string_write_native_v1 import WriteGuard,SOURCE as COPY
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_parser_basic_native_v1 as parser
import linux_match_token_native_v1 as token
import linux_string_native_v1 as strings
import linux_string_search_native_v1 as search
import argparse,hashlib,json,re,random,struct,subprocess,tempfile
from pathlib import Path
SOURCE=ROOT/"src/linux_match_unsigned_v1.hepta";COMPILER_SHA=parser.COMPILER_SHA
U64_SOURCE=ROOT/"src/linux_kstrtoull_v1.hepta";U32_SOURCE=ROOT/"src/linux_kstrto32_v1.hepta"
U64_SHA="7f530550a77915c3ee650f1bcb90d17386ec726aa3956e9d4c9cc40246454f88"
U32_SHA="7e05b6c07a0316929cd1c532125765bf76bf07378bc7c237001899567db3ea0e"
OPS=("match_uint","match_u64");WIDTH={"match_uint":4,"match_u64":8}
EINVAL=(-22)&MASK;ERANGE=(-34)&MASK
assert __debug__

class Substring(C.Structure):
    _fields_=[("from_",P),("to",P)]

def cbuild(d):
    raw=locked(parser.ORIGINAL,parser.ORIGINAL_SHA,parser.ORIGINAL_BLOB);locked(parser.HEADER,parser.HEADER_SHA,parser.HEADER_BLOB)
    ks=locked(token.KSTR,token.KSTR_SHA,token.KSTR_BLOB);kh=locked(token.KSTR_H,token.KSTR_H_SHA,token.KSTR_H_BLOB)
    string=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB)
    locked(search.CTYPE,search.CTYPE_SHA,search.CTYPE_BLOB);locked(search.TABLE,search.TABLE_SHA,search.TABLE_BLOB)
    defs=[extract(string,"memcpy")]
    for text,name,typ in ((ks,"_parse_integer_fixup_radix","const char *"),(ks,"_parse_integer_limit","unsigned int "),
                          (ks,"_kstrtoull","static int "),(ks,"kstrtoull","int "),(ks,"kstrtouint","int "),
                          (raw,"match_strlcpy","size_t "),(raw,"match_u64int","static int "),(raw,"match_uint","int "),(raw,"match_u64","int ")):
        at=text.index(typ+name+"(");end=text.index("\n}",at)+2;defs.append(text[at:end])
    ov=re.search(r"^#define KSTRTOX_OVERFLOW\s+[^\n]+",kh,re.M).group(0)
    parse=re.search(r"^#define _parse_integer0\(.*?\n[^\n]+",kh,re.M).group(0)
    buflen=re.search(r"^#define NUMBER_BUF_LEN\s+[^\n]+",raw,re.M).group(0)
    c=d/"original.c";c.write_text("#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n#include <limits.h>\n#include <errno.h>\n#include <linux/ctype.h>\ntypedef unsigned long long u64;\n"
            "#define unlikely(x) (x)\n#define check_mul_overflow(a,b,r) __builtin_mul_overflow((a),(b),(r))\n#define check_add_overflow(a,b,r) __builtin_add_overflow((a),(b),(r))\n"
            +ov+"\n"+parse+"\n#define _parse_integer(s,b,p) _parse_integer0(s,b,p)\n"+buflen+"\n"
            +"".join("#define "+x+" original_"+x+"\n" for x in ("memcpy","kstrtoull","kstrtouint","match_strlcpy","match_uint","match_u64"))
            +"#include <linux/parser.h>\n"+"\n".join(defs))
    shim=d/"linux";shim.mkdir();(shim/"compiler.h").write_text("/* no annotations */\n");(shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"ref{len(refs)}.so");run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(parser.BASE/"include"),"-I"+str(search.BASE/"include"),str(c),str(search.TABLE),"-o",str(so))
        lib=C.CDLL(str(so));refs.append({})
        for op in OPS:
            f=getattr(lib,"original_"+op);f.argtypes=[P,P];f.restype=C.c_int;refs[-1][op]=f
        reports.append({"opt":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    sources={"match_unsigned":src,"parser_basic":parser.SOURCE.read_bytes(),"copy":COPY.read_bytes(),
             "kstrtoull":U64_SOURCE.read_bytes(),"kstrto32":U32_SOURCE.read_bytes()}
    assert sha(sources["kstrtoull"])==U64_SHA and sha(sources["kstrto32"])==U32_SHA
    objs={};hashes={}
    for name,s in sources.items():
        raw=native(comp,s);p=d/(name+".o");p.write_bytes(raw);objs[name]=p;hashes[name]=sha(raw)
    old=json.loads((ROOT/"validation/native-linux-parser-v1-20261224/report-basic.json").read_text())
    assert hashes["parser_basic"]==old["build"]["caller_object_sha256"] and hashes["copy"]==old["build"]["provider_object_sha256"]
    caller=objs["match_unsigned"];ap=d/"caller.abi";run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),6)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[6,7,7],"result":1,"effects":14} for op in OPS]+[
        {"kind":1,"name":"native_linux_match_strlcpy_v1","parameters":[7,6],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_kstrtouint_v1","parameters":[6,1,7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_kstrtoull_v1","parameters":[6,1,7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_memcpy_v1","parameters":[7,6,1],"result":1,"effects":14}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_match_strlcpy_v1","native_linux_kstrtouint_v1","native_linux_kstrtoull_v1","native_linux_memcpy_v1"]
    assert len(re.findall(r"\bR_X86_64_\w+",rel))==4
    for omitted in list(objs)[1:]:
        r=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for n,p in objs.items() if n!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,list(objs.values()),"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,P,U,P,U];f.restype=U;fns[op]=f
    return fns,{"object_sha256":hashes,"provider_source_sha256":{"kstrtoull":U64_SHA,"kstrto32":U32_SHA},
                "abi":records,"actual_import_relocations":targets,"missing_providers_refused":4,"linked_relocations":0,"linked_sha256":sha(so.read_bytes())}

def model(op,data,old,workspace):
    if len(workspace)!=32:return INVALID,old,workspace
    prefix=data[:23]+b"\0";ws=prefix+workspace[len(prefix):]
    if len(data)>=24:return ERANGE,old,ws
    text=data.split(b"\0",1)[0];text=text[1:] if text.startswith(b"+") else text
    base=10 if op==OPS[0] else 0
    if not base:
        if re.match(rb"0[xX][0-9a-fA-F]",text):base=16;text=text[2:]
        elif text.startswith(b"0"):base=8
        else:base=10
    digits={8:rb"[0-7]*",10:rb"[0-9]*",16:rb"[0-9a-fA-F]*"}
    match=re.match(digits[base],text);prefix=match.group(0);tail=text[len(prefix):]
    value=int(prefix,base) if prefix else 0
    if value>MASK:return ERANGE,old,ws
    if not prefix or tail not in (b"",b"\n"):return EINVAL,old,ws
    width=WIDTH[op]
    if value>=(1<<(width*8)):return ERANGE,old,ws
    binary=value.to_bytes(width,"little");ws=ws[:24]+binary+ws[24+width:]
    if len(old)<width:return INVALID,old,ws
    return 0,binary+old[width:],ws

def check(fns,refs,op,data,old,workspace,end,pad):
    sg=Guard(data,end,pad);dg=WriteGuard(old,not end,pad);wg=WriteGuard(workspace,end,pad)
    try:
        sub=Substring(sg.pointer,sg.pointer+len(data))
        rc,want,ww=model(op,data,old,workspace);assert rc!=INVALID
        got=fns[op](sg.pointer,len(data),dg.pointer,len(old),wg.pointer,len(workspace))
        assert got==rc,(op,data[:32],got,rc);dg.check(want);wg.check(ww)
        for gs in refs:
            rd=WriteGuard(old,not end,pad)
            try:
                got=gs[op](C.byref(sub),rd.pointer)&MASK
                assert got==rc,(op,data[:32],got,rc);rd.check(want)
            finally:rd.close()
        return rc,want,ww
    finally:sg.close();dg.close();wg.close()

def corpus():
    seed=(b"",b"+",b"-",b"-0",b"+0",b"00",b"08",b"09",b"0x",b"0x0",b"0x1",b"0Xf",b"0xa\n",b"123x",b"123\n",b"123\n\n",
          b" 123",b"123 ",b"4294967295",b"4294967296",b"18446744073709551615",b"18446744073709551616",
          b"18446744073709551616q",b"18446744073709551615q",b"0xffffffffffffffff",b"0x10000000000000000",
          b"01777777777777777777777",b"02000000000000000000000",b"1\0invalid",b"\0"+"a".encode())
    for data in seed:
        for op in OPS:
            for suffix in (b"",b"\0",b"\n",b"\0tail",b"9"*24):
                yield op,data+suffix,b"\x91"*12,b"\x83"*32,True,0
    for pos in range(21):
        base=b"18446744073709551615\n"
        for x in range(256):
            raw=base[:pos]+bytes([x])+base[pos+1:]
            for op in OPS:yield op,raw,b"\x91"*12,b"\x83"*32,True,0
    rng=random.Random(24122535)
    for i in range(4096):
        val=rng.getrandbits(i%70)
        cases=(str(val).encode(),hex(val).encode(),b"0"+oct(val)[2:].encode())
        raw=rng.choice(cases) if i%4 else rng.randbytes(i%33)
        raw+=rng.choice((b"",b"\n",b"\0tail",b"q"))
        for op in OPS:
            yield op,raw,b"\x91"*(WIDTH[op]+i%9),rng.randbytes(32),bool(i&1),i%8
    for n in (23,24,25,4096,65536,65537):
        for op in OPS:yield op,b"0"*n,b"\x91"*12,b"\x83"*32,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};codes={"0":0,"EINVAL":0,"ERANGE":0};stream=hashlib.sha256()
        for row in corpus():
            rc,want,ww=check(fns,refs,*row);counts[row[0]]+=1;codes["0" if rc==0 else "EINVAL" if rc==EINVAL else "ERANGE"]+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+ww)
        # Original C returns without touching a result when bad syntax,
        # overflow or span>=24. The explicit workspace gets copied text.
        dead=Guard(b"",True)
        for op in OPS:
            for data in (b"invalid",b"18446744073709551616",b"0"*24):
                g=Guard(data,True);wg=WriteGuard(b"\x83"*32,True)
                try:
                    sub=Substring(g.pointer,g.pointer+len(data))
                    rc,_,ww=model(op,data,b"",wg.data)
                    assert rc in (EINVAL,ERANGE)
                    assert fns[op](g.pointer,len(data),dead.base,0,wg.pointer,32)==rc;wg.check(ww)
                    assert all((r[op](C.byref(sub),dead.base)&MASK)==rc for r in refs)
                finally:g.close();wg.close()
        dead.close()
        invalid=0
        for op,data,old,work in ((OPS[0],b"1",b"\x91"*4,b"\x83"*31),(OPS[1],b"1",b"\x91"*8,b"\x83"*33),
                                 (OPS[0],b"1",b"\x91"*3,b"\x83"*32),(OPS[1],b"1",b"\x91"*7,b"\x83"*32)):
            g=Guard(data,True);dg=WriteGuard(old,True);wg=WriteGuard(work,True)
            try:
                rc,want,ww=model(op,data,old,work);assert rc==INVALID
                assert fns[op](g.pointer,len(data),dg.pointer,len(old),wg.pointer,len(work))==INVALID
                dg.check(want);wg.check(ww);invalid+=1
            finally:g.close();dg.close();wg.close()
        needle=b'p32_base:u64 = const() {"value":10}';assert src.count(needle)==1
        md=d/"wrong-base";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'p32_base:u64 = const() {"value":0}'),md)
        assert [n for n in build["object_sha256"] if build["object_sha256"][n]!=mb["object_sha256"][n]]==["match_unsigned"]
        g=Guard(b"08",True);dg=WriteGuard(b"\x91"*4,True);wg=WriteGuard(b"\x83"*32,True)
        try:
            assert mf[OPS[0]](g.pointer,2,dg.pointer,4,wg.pointer,32)==EINVAL;dg.check(dg.data);wg.check(b"08\0"+b"\x83"*29)
            assert model(OPS[0],g.data,dg.data,wg.data)[0]==0
            assert fns[OPS[0]](g.pointer,2,dg.pointer,4,wg.pointer,32)==0;dg.check(b"\x08\0\0\0");wg.check(b"08\0"+b"\x83"*21+b"\x08\0\0\0"+b"\x83"*4)
        finally:g.close();dg.close();wg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary unsigned substring numeric wrappers using existing native strict parse modules","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":parser.ORIGINAL_SHA,"header_sha256":parser.HEADER_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows_by_export":counts,"original_return_counts":codes,"valid_rows":total,"original_c_comparisons":total*len(refs),
                "original_no_result_access_controls":6,"malformed_result_unchanged_rows":invalid,"compiled_wrong_base_rejected":True,
                "wrong_base_object_sha256":mb["object_sha256"]["match_unsigned"],"result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs),"codes":codes}))
if __name__=="__main__":main()
