#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Header inline UNESCAPE_ANY wrappers, real imported HIA core."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_string_unescape_native_v1 as core
import linux_ctype_native_v1 as ctype
import argparse,hashlib,json,re,struct,subprocess,tempfile
from pathlib import Path
SOURCE=ROOT/"src/linux_string_unescape_any_v1.hepta"
COMPILER_SHA=core.COMPILER_SHA
assert __debug__

def cbuild(d):
    core.cbuild(d)
    header=locked(core.HEADER,core.HEADER_SHA,core.HEADER_BLOB)
    defs=[]
    for name in ("string_unescape_any","string_unescape_any_inplace"):
        start=header.index("static inline int "+name+"(");end=header.index("\n}",start)+2
        defs.append(header[start:end])
    flags=re.search(r"^#define UNESCAPE_ANY\s*\\\n[^\n]+",header,re.M).group(0)
    c=d/"original.c";c.write_text(c.read_text()+"\n"+flags+"\n"+"\n".join(defs)
       +"\nint original_any(char *src,char *dst,size_t n){return string_unescape_any(src,dst,n);}\n"
       +"int original_any_inplace(char *buf){return string_unescape_any_inplace(buf);}\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"wrapper{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
             "-I"+str(d),"-I"+str(core.CTYPE_BASE/"include"),str(c),str(core.TABLE),"-o",str(so))
        lib=C.CDLL(str(so));dis=lib.original_any;ip=lib.original_any_inplace
        dis.argtypes=[P,P,U];ip.argtypes=[P];dis.restype=ip.restype=C.c_int
        refs.append((dis,ip));reports.append({"opt":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    sources=(("wrapper",src),("unescape",core.SOURCE.read_bytes()),("length",core.LENGTH.read_bytes()),
             ("ctype",ctype.SOURCE.read_bytes()),("digit",core.DIGIT.read_bytes()))
    objects={};hashes={}
    for n,s in sources:
        raw=native(comp,s);p=d/(n+".o");p.write_bytes(raw);objects[n]=p;hashes[n]=sha(raw)
    assert [hashes[n] for n in ("length","ctype","digit")]==[core.LENGTH_OBJ,core.CTYPE_OBJ_SHA,core.DIGIT_OBJ]
    ap=d/"caller.abi";caller=objects["wrapper"]
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    assert sha(caller.read_bytes())==hashes["wrapper"]
    records=abi_records(ap.read_bytes(),4)
    assert records==[
        {"kind":2,"name":"native_linux_string_unescape_any_v1","parameters":[7,6,1],"result":1,"effects":14},
        {"kind":2,"name":"native_linux_string_unescape_any_inplace_v1","parameters":[7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_string_unescape_v1","parameters":[7,6,1,1],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_string_unescape_inplace_v1","parameters":[7,1,1],"result":1,"effects":14}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_string_unescape_v1","native_linux_string_unescape_inplace_v1"]
    assert len(re.findall(r"\bR_X86_64_\w+",rel))==2
    missing=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for n,p in objects.items() if n!="unescape"),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
    assert missing.returncode
    so=link(d,list(objects.values()),"linked.so");lib=C.CDLL(str(so))
    dis=lib.native_linux_string_unescape_any_v1;ip=lib.native_linux_string_unescape_any_inplace_v1
    dis.argtypes=[P,U,P,U,U];ip.argtypes=[P,U];dis.restype=ip.restype=U
    return (dis,ip),{"object_sha256":hashes,"abi":records,"actual_import_relocations":targets,"linked_relocations":0,"missing_provider_refused":True,"linked_sha256":sha(so.read_bytes())}

def corpus():
    for src,old,size,flags,end,pad,ip in core.corpus():
        if flags==15 and (not ip or size==0):yield src,old,size,flags,end,pad,ip

def check(fns,refs,*row):
    adapted=(lambda o,ol,i,il,size,_flags:fns[0](o,ol,i,il,size),lambda o,ol,_size,_flags:fns[1](o,ol))
    refs2=[lambda i,o,n,f,dis=dis,ip=ip:ip(o) if row[-1] else dis(i,o,n) for dis,ip in refs]
    return core.check(adapted,refs2,*row)

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={"disjoint":0,"inplace":0};stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(fns,refs,*row);counts["inplace" if row[-1] else "disjoint"]+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        g=Guard(b"unterminated",True);dg=WriteGuard(b"\x91"*16,True)
        try:
            assert fns[0](dg.pointer,len(dg.data),g.pointer,len(g.data),0)==INVALID;dg.check(dg.data)
            assert fns[1](dg.pointer,len(dg.data))==INVALID;dg.check(dg.data)
        finally:g.close();dg.close()
        # Omit UNESCAPE_SPACE in compiled wrapper, keep all four provider
        # objects untouched and detect actual retained slash/n.
        needle=b'flags:u64 = const() {"value":15}';assert src.count(needle)==2
        md=d/"wrong-flags";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'flags:u64 = const() {"value":14}'),md)
        assert mb["object_sha256"]["wrapper"]!=build["object_sha256"]["wrapper"]
        assert all(mb["object_sha256"][n]==build["object_sha256"][n] for n in ("unescape","length","ctype","digit"))
        g=Guard(b"\\n\0",True);dg=WriteGuard(b"\x91"*4,True);ip=WriteGuard(b"\\n\0\x91",True)
        try:
            assert mf[0](dg.pointer,4,g.pointer,3,0)==2;dg.check(b"\\n\0\x91")
            assert mf[1](ip.pointer,4)==2;ip.check(ip.data)
        finally:g.close();dg.close();ip.close()
        count=sum(counts.values())
        report={"status":"PASS","scope":"ordinary inline UNESCAPE_ANY wrappers, real native core imports","full_linux_acceptance":"HOLD",
                "compiler_sha256":COMPILER_SHA,"source_sha256":sha(src),"header_sha256":core.HEADER_SHA,
                "build":build,"original_c_sha256":csha,"original_references":creports,"valid_rows_by_profile":counts,
                "valid_rows":count,"original_c_comparisons":count*len(refs),"invalid_unchanged_rows":2,
                "compiled_wrong_wrapper_flags_rejected":True,"wrong_wrapper_object_sha256":mb["object_sha256"]["wrapper"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":count,"original_c_comparisons":count*len(refs)}))
if __name__=="__main__":main()
