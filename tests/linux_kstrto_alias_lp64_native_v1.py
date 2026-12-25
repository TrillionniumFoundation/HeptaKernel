#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual LP64 original kstrto internal and inline aliases, shared native imports."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_kstrto_narrow_native_v1 as narrow
import linux_match_unsigned_native_v1 as unsigned
import linux_match_token_native_v1 as token
import linux_kstrtoull_v1_cases as ull_cases
import linux_kstrto32_v1_cases as int_cases
import argparse,hashlib,json,re,struct,subprocess,tempfile
from pathlib import Path

SOURCE=ROOT/"src/linux_kstrto_alias_lp64_v1.hepta";COMPILER_SHA=token.COMPILER_SHA
HEADER=ROOT/"tests/linux_reference/kstrtoull_locked/include/linux/kstrtox.h"
HEADER_SHA="5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171";HEADER_BLOB="b41b9736886ff043f13bceb676e829603f128548"
OPS=("_kstrtoul","_kstrtol","kstrtoul","kstrtol","kstrtou64","kstrtos64","kstrtou32","kstrtos32")
PROVIDERS=dict(zip(OPS,("kstrtoull","kstrtoll","kstrtoull","kstrtoll","kstrtoull","kstrtoll","kstrtouint","kstrtoint")))
WIDTH={op:4 if op.endswith("32") else 8 for op in OPS}
SIGNED={"_kstrtol","kstrtol","kstrtos64","kstrtos32"}
EINVAL=(-22)&MASK;ERANGE=(-34)&MASK
assert __debug__ and C.sizeof(C.c_long)==C.sizeof(C.c_longlong)==8 and C.sizeof(C.c_int)==4

def cbuild(d):
    narrow.cbuild(d)
    ks=locked(token.KSTR,token.KSTR_SHA,token.KSTR_BLOB);header=locked(HEADER,HEADER_SHA,HEADER_BLOB)
    defs=[]
    for n in ("_kstrtoul","_kstrtol","kstrtoint"):
        at=ks.index("int "+n+"(");end=ks.index("\n}",at)+2;defs.append(ks[at:end])
    for n in OPS[2:]:
        at=header.index("static inline int __must_check "+n+"(");end=header.index("\n}",at)+2;defs.append(header[at:end])
    c=d/"original.c"
    c.write_text(c.read_text()+"\ntypedef long long s64;typedef uint32_t u32;typedef int32_t s32;\n#define __must_check\n"
        +"".join("#define "+x+" original_"+x+"\n" for x in ("_kstrtoul","_kstrtol","kstrtoint",*OPS[2:]))
        +"\n".join(defs)+"\n"
        +"\n".join(
        f"int ref_{op}(const char *s,unsigned b,{typ} *r){{return original_{op}(s,b,r);}}"
        for op,typ in zip(OPS[2:],("unsigned long","long","u64","s64","u32","s32"))))
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        p=d/(f"alias{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(unsigned.parser.BASE/"include"),"-I"+str(unsigned.search.BASE/"include"),str(c),str(unsigned.search.TABLE),"-o",str(p))
        lib=C.CDLL(str(p));refs.append({})
        for op in OPS:
            f=getattr(lib,("original_" if op.startswith("_") else "ref_")+op);f.argtypes=[P,C.c_uint,P];f.restype=C.c_int;refs[-1][op]=f
        reports.append({"opt":opt,"signed_char":signed,"sha256":sha(p.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    sources={"alias":src,"kstrtoull":unsigned.U64_SOURCE.read_bytes(),"kstrtoll":narrow.S64_SOURCE.read_bytes(),"kstrto32":unsigned.U32_SOURCE.read_bytes()}
    assert [sha(sources[n]) for n in ("kstrtoull","kstrtoll","kstrto32")]==[unsigned.U64_SHA,narrow.S64_SHA,unsigned.U32_SHA]
    objs={};hashes={}
    for n,s in sources.items():
        raw=native(comp,s);p=d/(n+".o");p.write_bytes(raw);objs[n]=p;hashes[n]=sha(raw)
    u=json.loads((ROOT/"validation/native-linux-parser-v1-20261224/report-match-unsigned.json").read_text())
    nn=json.loads((ROOT/"validation/native-linux-kstrto-narrow-v1-20261224/report.json").read_text())
    assert [hashes[n] for n in ("kstrtoull","kstrto32")]==[u["build"]["object_sha256"][n] for n in ("kstrtoull","kstrto32")]
    assert hashes["kstrtoll"]==nn["build"]["object_sha256"]["kstrtoll"]
    caller=objs["alias"];ap=d/"caller.abi";run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),12)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[6,1,7],"result":1,"effects":14} for op in OPS]+[
        {"kind":1,"name":"native_linux_"+op+"_v1","parameters":[6,1,7],"result":1,"effects":14}
        for op in ("kstrtoull","kstrtoll","kstrtouint","kstrtoint")]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert len(targets)==8 and len(re.findall(r"\bR_X86_64_\w+",rel))==8
    # The unchanged ABI and actual target are checked against each
    # production source alias in the positive variant.
    if src==SOURCE.read_bytes():assert targets==["native_linux_"+PROVIDERS[op]+"_v1" for op in OPS]
    for omitted in list(objs)[1:]:
        r=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for n,p in objs.items() if n!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,list(objs.values()),"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,U,P,U];f.restype=U;fns[op]=f
    return fns,{"object_sha256":hashes,"abi":records,"actual_import_relocations":targets,"missing_providers_refused":3,
                "linked_relocations":0,"linked_sha256":sha(so.read_bytes())}

def model(op,data,base,old):
    width=WIDTH[op]
    base&=0xffffffff
    if len(old)!=width or not 1<=len(data)<=4096 or base>16 or b"\0" not in data:return EINVAL,old,False
    text=data.split(b"\0",1)[0];negative=False
    if text.startswith(b"+"):text=text[1:]
    elif op in SIGNED and text.startswith(b"-"):text=text[1:];negative=True
    if not base:
        if re.match(rb"0[xX][0-9a-fA-F]",text):base=16
        elif text.startswith(b"0"):base=8
        else:base=10
    if base==16 and text[:2].lower()==b"0x":text=text[2:]
    alphabet=b"0123456789abcdef"[:base];n=0
    while n<len(text) and bytes([text[n]]).lower() in alphabet:n+=1
    value=int(text[:n],base) if n and base>=2 else 0
    if value>MASK:return ERANGE,old,True
    if not n or text[n:] not in (b"",b"\n"):return EINVAL,old,True
    bits=8*width
    if op in SIGNED:
        if negative:value=-value
        if not -(1<<(bits-1))<=value<(1<<(bits-1)):return ERANGE,old,True
    elif value>=1<<bits:return ERANGE,old,True
    return 0,(value&((1<<bits)-1)).to_bytes(width,"little"),True

def corpus():
    cases=ull_cases.selected_cases();ints=int_cases.selected_cases()
    for op in OPS:
        if WIDTH[op]==4:
            rows=(c for c in ints if c.entry==("native_linux_kstrtoint_v1" if op in SIGNED else "native_linux_kstrtouint_v1"))
        elif op in SIGNED:
            rows=(c for c in ints if c.entry=="native_linux_kstrtoint_v1")
        else:rows=iter(cases)
        for i,c in enumerate(rows):
            # Preserve original metadata-invalid output shapes, but use
            # exact 8-byte width adaptation of valid 4-byte source rosters.
            old=c.output if WIDTH[op]==4 or op not in SIGNED else (b"\x91"*8 if len(c.output)==4 else c.output)
            yield op,c.captured,c.raw_base,old,bool(i&1),i%8
        if op in SIGNED and WIDTH[op]==8:
            for v in (-9223372036854775809,-9223372036854775808,-9223372036854775807,9223372036854775807,9223372036854775808,
                      -18446744073709551615,-18446744073709551616,18446744073709551615,18446744073709551616):
                yield op,str(v).encode()+b"\0",10,b"\x91"*8,True,0

def check(fns,refs,op,data,base,old,end,pad):
    sg=Guard(data,end,pad);dg=WriteGuard(old,not end,pad)
    try:
        rc,want,c_valid=model(op,data,base,old)
        got=fns[op](sg.pointer,len(data),base,dg.pointer,len(old))
        assert got==rc,(op,data[:32],base,got,rc);dg.check(want)
        if c_valid:
            for r in refs:
                rd=WriteGuard(old,not end,pad)
                try:assert r[op](sg.pointer,base&0xffffffff,rd.pointer)&MASK==rc;rd.check(want)
                finally:rd.close()
        return rc,want,c_valid
    finally:sg.close();dg.close()

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};c_valid_n=adapter=0;stream=hashlib.sha256()
        for row in corpus():
            rc,want,c_valid=check(fns,refs,*row);counts[row[0]]+=1;c_valid_n+=int(c_valid);adapter+=int(not c_valid)
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        dead=Guard(b"",True)
        for op in OPS:
            for data in (b"invalid\0",b"18446744073709551616x\0"):
                g=Guard(data,True)
                try:
                    rc,_,_=model(op,data,10,b"\x91"*WIDTH[op]);assert rc in (EINVAL,ERANGE)
                    assert fns[op](g.pointer,len(data),10,dead.base,WIDTH[op])==rc
                    assert all((r[op](g.pointer,10,dead.base)&MASK)==rc for r in refs)
                finally:g.close()
        dead.close()
        # Route the signed32 header wrapper to unsigned32 provider.
        needle=b'"function":"native_linux_kstrtoint_v1"';assert src.count(needle)==1
        md=d/"wrong-alias";md.mkdir()
        other=b'"function":"native_linux_kstrtouint_v1"';assert src.count(other)==1
        mutated=src.replace(needle,b'"function":"temporary_alias"').replace(other,needle).replace(b'"function":"temporary_alias"',other)
        mf,mb=hbuild(comp,mutated,md)
        assert [n for n in build["object_sha256"] if build["object_sha256"][n]!=mb["object_sha256"][n]]==["alias"]
        g=Guard(b"-1\0",True);dg=WriteGuard(b"\x91"*4,True)
        try:
            assert mf["kstrtos32"](g.pointer,3,10,dg.pointer,4)==EINVAL;dg.check(dg.data)
            assert model("kstrtos32",g.data,10,dg.data)[0]==0
        finally:g.close();dg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary LP64 internal and six exact header aliases through existing native strict providers","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":token.KSTR_SHA,"header_sha256":HEADER_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "native_rows_by_export":counts,"native_rows":total,"c_valid_rows":c_valid_n,"adapter_only_rows":adapter,
                "original_c_comparisons":c_valid_n*len(refs),"original_no_result_access_controls":16,
                "compiled_wrong_alias_rejected":True,"wrong_alias_object_sha256":mb["object_sha256"]["alias"],"result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":c_valid_n*len(refs),"adapter":adapter}))
if __name__=="__main__":main()
