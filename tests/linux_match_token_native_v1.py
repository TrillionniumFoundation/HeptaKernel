#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary text token table matching and precise partial offset captures."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,extract
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_parser_basic_native_v1 as parser
import linux_string_native_v1 as strings
import linux_string_search_native_v1 as search
import linux_string_compare_native_v1 as strlen_provider
import linux_hex_native_v1 as hexlib
import argparse,hashlib,json,re,random,struct,subprocess,tempfile
from pathlib import Path

SOURCE=ROOT/"src/linux_match_token_v1.hepta";COMPILER_SHA=parser.COMPILER_SHA
VSPRINTF=parser.BASE/"lib/vsprintf.c";VSPRINTF_SHA="39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c";VSPRINTF_BLOB="1d95ab9314bf7d16623129d51930a0e17cd60bd6"
KSTR=ROOT/"tests/linux_reference/kstrtoull_locked/lib/kstrtox.c";KSTR_SHA="b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8";KSTR_BLOB="bac1c057e1b0daade671176d252c0e4a1ae73c89"
KSTR_H=KSTR.with_suffix(".h");KSTR_H_SHA="7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c";KSTR_H_BLOB="73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b"
assert __debug__

class Token(C.Structure):
    _fields_=[("token",C.c_int),("pattern",P)]

def cbuild(d):
    raw=locked(parser.ORIGINAL,parser.ORIGINAL_SHA,parser.ORIGINAL_BLOB);locked(parser.HEADER,parser.HEADER_SHA,parser.HEADER_BLOB)
    vs=locked(VSPRINTF,VSPRINTF_SHA,VSPRINTF_BLOB);ks=locked(KSTR,KSTR_SHA,KSTR_BLOB);kh=locked(KSTR_H,KSTR_H_SHA,KSTR_H_BLOB)
    string=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB)
    locked(search.CTYPE,search.CTYPE_SHA,search.CTYPE_BLOB);locked(search.TABLE,search.TABLE_SHA,search.TABLE_BLOB)
    defs=[]
    for name,typ in (("strchr","char *"),("strncmp","int "),("strcmp","int "),("strlen","size_t ")):
        at=string.index(typ+name+"(");end=string.index("\n}",at)+2;defs.append(string[at:end])
    for text,name,typ in ((ks,"_parse_integer_fixup_radix","const char *"),(ks,"_parse_integer_limit","unsigned int "),
                          (vs,"simple_strntoull","static unsigned long long "),(vs,"simple_strtoull","unsigned long long "),
                          (vs,"simple_strtoul","unsigned long "),(vs,"simple_strtol","long "),
                          (raw,"match_one","static int "),(raw,"match_token","int ")):
        at=text.index(typ+name+"(");end=text.index("\n}",at)+2;defs.append(text[at:end])
    ov=re.search(r"^#define KSTRTOX_OVERFLOW\s+[^\n]+",kh,re.M).group(0)
    # The exact four-argument _parse_integer1 definition in locked header.
    parse=re.search(r"^#define _parse_integer1\(.*?\n[^\n]+",kh,re.M).group(0)
    c=d/"original.c";c.write_text("#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n#include <limits.h>\n#include <linux/ctype.h>\ntypedef uint64_t u64;\n"
            "#define unlikely(x) (x)\n#define check_mul_overflow(a,b,r) __builtin_mul_overflow((a),(b),(r))\n#define check_add_overflow(a,b,r) __builtin_add_overflow((a),(b),(r))\n"
            +ov+"\n"+parse+"\n#define _parse_integer(s,b,p,n) _parse_integer1(s,b,p,n)\n"
            +"".join("#define "+x+" original_"+x+"\n" for x in ("strchr","strncmp","strcmp","strlen","simple_strtoull","simple_strtoul","simple_strtol","match_token"))
            +"#include <linux/parser.h>\n"+"\n".join(defs))
    shim=d/"linux";shim.mkdir();(shim/"compiler.h").write_text("/* no annotations */\n");(shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"ref{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(parser.BASE/"include"),"-I"+str(search.BASE/"include"),str(c),str(search.TABLE),"-o",str(so))
        lib=C.CDLL(str(so));fn=lib.original_match_token;fn.argtypes=[P,P,P];fn.restype=C.c_int
        refs.append(fn);reports.append({"opt":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    raw=native(comp,src);providers=[native(comp,strlen_provider.LENGTH.read_bytes()),native(comp,hexlib.DIGIT.read_bytes())]
    selected=json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v5.json").read_text())
    pins={r["module"]:r["object_sha256"] for r in selected["selected_modules"]}
    assert [sha(x) for x in providers]==[pins["linux_string_cstr_v1"],pins["linux_hex_digit_v1"]]
    caller=d/"caller.o";caller.write_bytes(raw);paths=[]
    for n,obj in zip(("length","hex"),providers):
        p=d/(n+".o");p.write_bytes(obj);paths.append(p)
    ap=d/"caller.abi";run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),3)
    assert records==[
        {"kind":2,"name":"native_linux_match_token_v1","parameters":[7,6,6],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_hex_to_bin_v1","parameters":[1],"result":1,"effects":8}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert sorted(targets)==sorted(["native_linux_strlen_v1"]*2+["native_linux_hex_to_bin_v1"]*2)
    assert len(re.findall(r"\bR_X86_64_\w+",rel))==4
    for omitted in paths:
        r=subprocess.run(["ld","-shared","--no-undefined",str(caller),*(str(x) for x in paths if x!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,[caller,*paths],"linked.so");lib=C.CDLL(str(so));f=lib.native_linux_match_token_v1;f.argtypes=[P,U,P,U,P,U];f.restype=U
    return f,{"caller_object_sha256":sha(raw),"provider_object_sha256":[sha(x) for x in providers],"abi":records,
              "linked_relocations":0,"actual_import_relocations":targets,"missing_providers_refused":2,"linked_sha256":sha(so.read_bytes())}

def pack_table(rows):
    data=bytearray();records=[];floor=8+24*len(rows)
    for token,pattern in rows:
        if pattern is None:records.append(struct.pack("<QQQ",token&0xffffffff,MASK,0))
        else:
            records.append(struct.pack("<QQQ",token&0xffffffff,floor+len(data),len(pattern)))
            data.extend(pattern)
    return struct.pack("<Q",len(rows))+b"".join(records)+data

def numeric_end(data,start,mode):
    # Independent lexical rule for simple_strtoul end pointer, not
    # kstrto* strict numeric conversion; minus may itself be consumed.
    prefix=data[start:]
    at=start
    if mode==ord("d") and prefix.startswith(b"-"):prefix=prefix[1:];at+=1
    base=8 if mode==ord("o") else 16 if mode==ord("x") else 0
    if not base:
        if re.match(rb"0[xX][0-9a-fA-F]",prefix):base=16
        elif prefix.startswith(b"0"):base=8
        else:base=10
    if base==16 and prefix[:2].lower()==b"0x":prefix=prefix[2:];at+=2
    classes={8:rb"[0-7]*",10:rb"[0-9]*",16:rb"[0-9a-fA-F]*"}
    return at+len(re.match(classes[base],prefix).group(0))

def model(src,rows,old):
    text=src.split(b"\0",1)[0];args=list(struct.unpack_from("<6Q",old))
    for token,pattern in rows:
        if pattern is None:return token&MASK,struct.pack("<6Q",*args)+old[48:]
        p=pattern.split(b"\0",1)[0];s=0;at=0;argc=0
        while True:
            meta=p.find(b"%",at)
            if meta<0:
                if p[at:]==text[s:]:return token&MASK,struct.pack("<6Q",*args)+old[48:]
                break
            literal=p[at:meta]
            if not text[s:].startswith(literal):break
            s+=len(literal);at=meta+1
            width=MASK
            digits=re.match(rb"[0-9]+",p[at:])
            if digits:
                width=min(int(digits.group(0)),MASK)&0xffffffff;at+=len(digits.group(0))
            elif p[at:at+1]==b"%":
                if text[s:s+1]!=b"%":break
                s+=1;at+=1;continue
            if argc>=3:break
            args[2*argc]=s
            code=p[at] if at<len(p) else 0;at+=1
            if code==ord("s"):
                if s==len(text):break
                end=s+min(width,len(text)-s);args[2*argc+1]=end
            elif code in b"duox":
                end=numeric_end(text,s,code);args[2*argc+1]=end
                if end==s:break
            else:break
            s=end;argc+=1
    raise AssertionError("C-valid logical table needs successful early row or sentinel")

def check(fn,refs,src,rows,old,end,pad):
    sg=Guard(src,end,pad);tg=Guard(pack_table(rows),not end,pad);dg=WriteGuard(old,end,pad)
    pg=[Guard(p,True) if p is not None else None for _,p in rows]
    arr=(Token*len(rows))(*(Token(t,g.pointer if g is not None else None) for (t,_),g in zip(rows,pg)))
    try:
        rc,want=model(src,rows,old)
        actual=fn(dg.pointer,len(old),sg.pointer,len(src),tg.pointer,len(tg.data))
        assert actual==rc,(src[:50],rows,actual,rc);dg.check(want)
        def pointers(value):
            offsets=struct.unpack_from("<6Q",value)
            return struct.pack("<6Q",*(0 if x==MASK else sg.pointer+x for x in offsets))+value[48:]
        for ref in refs:
            rd=WriteGuard(pointers(old),end,pad)
            try:
                actual=ref(sg.pointer,C.addressof(arr),rd.pointer)&MASK
                assert actual==rc,(src[:50],rows,actual,rc)
                rd.check(pointers(want))
            finally:rd.close()
        return rc,want
    finally:
        sg.close();tg.close();dg.close()
        for g in pg:
            if g is not None:g.close()

def corpus():
    patterns=(b"",b"a",b"aa",b"%s",b"%0s",b"%1s",b"%2s",b"%3s",b"%s%s",b"%1s%s",b"%s,",b"%1s,",
      b"%%%s",b"%%",b"%",b"%q",b"%1%",b"%d",b"%u",b"%o",b"%x",b"%1d",b"%0d",b"%100u",b"%d%s",
      b"%u,%u",b"%1s%1s%1s",b"%1s%1s%1s%1s",b"n=%d",b"x=%x",b"%1s:%2s",b"%4294967296s",b"%4294967297s",
      b"%18446744073709551615s",b"%18446744073709551616s",b"%999999999999999999999999999999999999s",
      b"a=%d,b=%1s,c=%x",b"\xff%s",b"%s\0ignored",b"%0s%s",b"%1s%%")
    texts=(b"",b"a",b"aa",b"aaa",b"aaaa",b"abc",b"a,b",b"%",b"%a",b"%%",b"-",b"+",b"-0",b"+0",b"0",
           b"09",b"08",b"0x",b"0X",b"0x0",b"-0x",b"-0xA",b"0Xf",b"0xx",b"123",b"123x",b"123,4",b"-12",
           b"+12",b"9999999999999999999999999999999",b"1,2",b"n=-",b"n=09",b"n=12\n",b"x=0x",
           b"a=1,b=z,c=Af",b"a=1,b=z,c=x",b"\xffabc",b"\xa0",b"abc\0tail",b"a:b",b"0123456")
    ini=struct.pack("<6Q",MASK,0,MASK,0,MASK,0)+b"\x91"*8
    for i,p in enumerate(patterns):
        for j,s in enumerate(texts):
            for fallback in (-1,0):
                yield s+b"\0",[(i+1,p+b"\0"),(fallback,None)],ini,True,0
    for x in range(256):
        for p in (b"%d",b"%u",b"%o",b"%x",b"%1s",b"%s",b"%"+bytes([x])):
            yield bytes([x])+b"12\0",[(1,p+b"\0"),(2,b"%s\0"),(-1,None)],ini,True,0
    rng=random.Random(24122534)
    for i in range(5000):
        if i%3:
            s=rng.choice(texts)+b"\0"
        else:s=rng.randbytes(i%24)+b"\0"
        rows=[(rng.randrange(-2147483648,2147483648),rng.choice(patterns)+b"\0") for _ in range(i%6+1)]
        rows.append((rng.randrange(-2147483648,2147483648),None))
        lim=s.index(0)
        old=struct.pack("<6Q",*(MASK if rng.randrange(2) else rng.randrange(lim+1) for _ in range(6)))+b"\x91"*(i%9)
        yield s,rows,old,bool(i&1),i%8
    for n in (127,128,129,4095):
        s=b"9"*n+b"\0"
        yield s,[(1,b"%u\0"),(-1,None)],ini,True,0
        yield s,[(1,b"%1s%2s%s\0"),(-1,None)],ini,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fn,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        count=changed_fallback=0;stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fn,refs,*row);count+=1
            if rc==(row[1][-1][0]&MASK) and want!=row[2]:changed_fallback+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        ini=struct.pack("<6Q",MASK,0,MASK,0,MASK,0)
        table=pack_table([(1,b"%1sX\0"),(-1,None)])
        bad_after=bytearray(table);struct.pack_into("<Q",bad_after,8+24+8,1)
        # Earlier failed pattern writes partial captures in C-valid cases;
        # malformed later offset in this adapter must be refused unchanged.
        malformed=[b"",struct.pack("<Q",0),struct.pack("<Q",129),table[:10],
             pack_table([(1,b"%s")]),bytes(bad_after),pack_table([(1,b"no\0")]),
             pack_table([(1,b"\0"+b"x"*4096),(-1,None)])]
        for bad in malformed:
            sg=Guard(b"abc\0",True);tg=Guard(bad,True);dg=WriteGuard(ini,True)
            try:assert fn(dg.pointer,48,sg.pointer,4,tg.pointer,len(bad))==INVALID;dg.check(ini)
            finally:sg.close();tg.close();dg.close()
        # Two extra malformed input/output metadata controls.
        for s,old in ((b"unterminated",ini),(b"abc\0",ini[:47])):
            sg=Guard(s,True);tg=Guard(table,True);dg=WriteGuard(old,True)
            try:assert fn(dg.pointer,len(old),sg.pointer,len(s),tg.pointer,len(table))==INVALID;dg.check(old)
            finally:sg.close();tg.close();dg.close()
        early=bytearray(pack_table([(7,b"%s\0"),(-1,None)]));struct.pack_into("<Q",early,8+24+8,1)
        sg=Guard(b"abc\0",True);tg=Guard(bytes(early),True);dg=WriteGuard(ini,True)
        try:assert fn(dg.pointer,48,sg.pointer,4,tg.pointer,len(early))==7;dg.check(struct.pack("<6Q",0,3,MASK,0,MASK,0))
        finally:sg.close();tg.close();dg.close()
        # Wrong argc cap 2 rejects the third real capture. Provider bytes
        # unchanged, normal C succeeds and captures three ranges.
        needle=b'ar_three:u64 = const() {"value":3}';assert src.count(needle)==1
        md=d/"wrong-argc";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'ar_three:u64 = const() {"value":2}'),md)
        assert mb["caller_object_sha256"]!=build["caller_object_sha256"] and mb["provider_object_sha256"]==build["provider_object_sha256"]
        rows=[(7,b"%1s%1s%1s\0"),(-1,None)];sg=Guard(b"abc\0",True);tg=Guard(pack_table(rows),True);dg=WriteGuard(ini,True)
        try:
            assert mf(dg.pointer,48,sg.pointer,4,tg.pointer,len(tg.data))==MASK;dg.check(struct.pack("<6Q",0,1,1,2,MASK,0))
            assert model(sg.data,rows,ini)[0]==7
        finally:sg.close();tg.close();dg.close()
        report={"status":"PASS","scope":"ordinary text pattern tables and bounded substring offset capture only","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":parser.ORIGINAL_SHA,"header_sha256":parser.HEADER_SHA,
                "vsprintf_sha256":VSPRINTF_SHA,"kstrtox_sha256":KSTR_SHA,"original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows":count,"original_c_comparisons":count*len(refs),"fallback_rows_with_partial_capture":changed_fallback,
                "malformed_unchanged_rows":len(malformed)+2,"first_match_ignores_unreached_malformed_record":True,
                "compiled_wrong_arg_count_rejected":True,"wrong_arg_count_object_sha256":mb["caller_object_sha256"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":count,"original_c_comparisons":count*len(refs),"fallback_partial_capture":changed_fallback}))
if __name__=="__main__":main()
