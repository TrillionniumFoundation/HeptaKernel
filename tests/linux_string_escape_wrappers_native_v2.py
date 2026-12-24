#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Single selected native escape core adds three exact header wrappers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_string_escape_native_v1 as core
import linux_ctype_native_v1 as ctype
import argparse,hashlib,json,re,random,struct,subprocess,tempfile
from pathlib import Path

SOURCE=ROOT/"src/linux_string_escape_wrappers_v2.hepta"
COMPILER_SHA=core.COMPILER_SHA
OPS=("string_escape_mem","string_escape_str","string_escape_mem_any_np","string_escape_str_any_np")
assert __debug__

def cbuild(d):
    core.cbuild(d)
    header=locked(core.HEADER,core.HEADER_SHA,core.HEADER_BLOB)
    string=locked(core.STRING_ORIGINAL,core.STRING_SHA,core.STRING_BLOB)
    at=string.index("size_t strlen(");end=string.index("\n}",at)+2
    defs=[string[at:end]]
    for name in ("string_escape_mem_any_np","string_escape_str","string_escape_str_any_np"):
        at=header.index("static inline int "+name+"(");end=header.index("\n}",at)+2
        defs.append(header[at:end])
    flags=[re.search(r"^#define ESCAPE_ANY\s*\\\n[^\n]+",header,re.M).group(0),
           re.search(r"^#define ESCAPE_ANY_NP\s+[^\n]+",header,re.M).group(0)]
    c=d/"original.c"
    c.write_text(c.read_text()+"\n#define strlen original_strlen\n"+"\n".join(flags+defs)+'''
int original_str(const char *src,char *dst,size_t len,unsigned int flags,const char *only)
{return string_escape_str(src,dst,len,flags,only);}
int original_mem_any(const char *src,size_t len,char *dst,size_t cap,const char *only)
{return string_escape_mem_any_np(src,len,dst,cap,only);}
int original_str_any(const char *src,char *dst,size_t len,const char *only)
{return string_escape_str_any_np(src,dst,len,only);}
''')
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"wrapper{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(core.CTYPE_BASE/"include"),"-I"+str(core.HEX_BASE/"include"),str(c),str(core.TABLE),"-o",str(so))
        lib=C.CDLL(str(so))
        fs=(lib.original_string_escape_mem,lib.original_str,lib.original_mem_any,lib.original_str_any)
        for f,args in zip(fs,([P,U,P,U,C.c_uint32,P],[P,P,U,C.c_uint32,P],[P,U,P,U,P],[P,P,U,P])):
            f.argtypes=args;f.restype=C.c_int
        refs.append(dict(zip(OPS,fs)));reports.append({"opt":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    raw=native(comp,src);providers=[native(comp,core.LENGTH.read_bytes()),native(comp,ctype.SOURCE.read_bytes())]
    assert [sha(x) for x in providers]==[core.LENGTH_OBJ,core.CTYPE_OBJ_SHA]
    caller=d/"caller.o";caller.write_bytes(raw);paths=[]
    for n,obj in zip(("length","ctype"),providers):
        p=d/(n+".o");p.write_bytes(obj);paths.append(p)
    ap=d/"caller.abi";run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),8)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[7,6,6],"result":1,"effects":14} for op in OPS]+[
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_strchr_v1","parameters":[6,1],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_isascii_v1","parameters":[1],"result":1,"effects":0},
        {"kind":1,"name":"native_linux_isprint_v1","parameters":[1],"result":1,"effects":8}]
    rel=run("readelf","-Wr",str(caller)).decode()
    targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_strlen_v1"]*3+["native_linux_strchr_v1","native_linux_isascii_v1","native_linux_isprint_v1"]
    assert len(re.findall(r"\bR_X86_64_\w+",rel))==6
    for omitted in paths:
        r=subprocess.run(["ld","-shared","--no-undefined",str(caller),*(str(x) for x in paths if x!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,[caller,*paths],"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,P,U,P,U];f.restype=U;fns[op]=f
    return fns,{"caller_object_sha256":sha(raw),"provider_object_sha256":[sha(x) for x in providers],
                "abi":records,"import_relocation_targets":targets,"linked_relocations":0,"missing_providers_refused":2,
                "linked_sha256":sha(so.read_bytes())}

def corpus():
    # Existing valid corpus is replayed separately; all flags and every byte
    # in new NUL-terminated wrapper inputs, including embedded NUL cutoff.
    for flags in range(512):
        for byte in range(256):
            for dictionary in (None,b"A\x80\x0a\0"):
                raw=bytes([byte])+b"\\\x0a\0tail"
                yield "string_escape_str",raw,b"\x91"*((flags+byte)%10),flags,dictionary,True,0
    for byte in range(256):
        for dictionary in (None,b"\0",b"A\x80\x0a\0",b"\xff\0tail"):
            for size in (0,1,2,3,4,8,32):
                for op in OPS[2:]:
                    raw=bytes([byte])+b"\\\x0a\0tail"
                    yield op,raw,b"\x91"*size,31,dictionary,True,0
    rng=random.Random(24122529)
    for i in range(2000):
        raw=rng.randbytes(i%129)+b"\0tail"
        dic=None if i%4==0 else rng.randbytes(i%17)+b"\0";old=b"\x91"*rng.randrange(4*len(raw)+1)
        for op in OPS[1:]:yield op,raw,old,rng.getrandbits(32) if op==OPS[1] else 31,dic,bool(i&1),i%8
    for n in (127,128,129,4095,4096,4097,65535):
        raw=b"\x0a"*n+b"\0"
        for op in OPS[1:]:yield op,raw,b"\x91"*(2*n),31,None,True,0

def check(fns,refs,op,src,old,flags,dictionary,end,pad):
    is_str=op in ("string_escape_str","string_escape_str_any_np")
    data=src[:src.index(0)] if is_str else src
    flags=flags if op=="string_escape_str" else 31
    conf=core.config(flags,dictionary) if op=="string_escape_str" else dictionary or b""
    sg=Guard(src,not end,pad);dg=WriteGuard(old,end,pad);cfg=Guard(conf,True)
    only=Guard(dictionary,True) if dictionary is not None else None
    try:
        rc,want=core.model(data,old,flags,dictionary);assert rc!=INVALID
        got=fns[op](dg.pointer,len(old),sg.pointer,len(src),cfg.pointer,len(conf))
        assert got==rc,(op,src[:8],len(old),flags,dictionary,got,rc);dg.check(want)
        for gs in refs:
            f=gs[op];rd=WriteGuard(old,end,pad)
            try:
                d=only.pointer if only else None
                if op=="string_escape_str":got=f(sg.pointer,rd.pointer,len(old),flags&0xffffffff,d)
                elif op=="string_escape_mem_any_np":got=f(sg.pointer,len(src),rd.pointer,len(old),d)
                else:got=f(sg.pointer,rd.pointer,len(old),d)
                assert got==rc;rd.check(want)
            finally:rd.close()
        return rc,want
    finally:
        sg.close();dg.close();cfg.close()
        if only:only.close()

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        old=json.loads((ROOT/"validation/native-linux-string-helpers-v1-20261224/report-escape.json").read_text())
        stream=hashlib.sha256();count=trunc=0
        for row in core.corpus():
            rc,want=core.check(fns[OPS[0]],[r[OPS[0]] for r in refs],*row)
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
            count+=1;trunc+=int(rc>len(row[1]))
        assert (count,trunc,stream.hexdigest())==(old["valid_rows"],old["truncated_rows"],old["result_stream_sha256"])
        counts={op:0 for op in OPS[1:]};streams={op:hashlib.sha256() for op in OPS[1:]}
        for row in corpus():
            op=row[0];rc,want=check(fns,refs,*row)
            counts[op]+=1;streams[op].update(struct.pack("<QQ",rc,len(want)));streams[op].update(want)
        invalid=0
        for op,raw,cfg in ((OPS[0],b"a",b""),(OPS[1],b"a",core.config(31,None)),(OPS[1],b"a\0",b"x"),
                           (OPS[2],b"a",b"unterminated"),(OPS[3],b"a",b""),
                           (OPS[3],b"a\0",b"x")):
            sg=Guard(raw,True);dg=WriteGuard(b"\x91"*16,True);cg=Guard(cfg,True)
            try:
                assert fns[op](dg.pointer,16,sg.pointer,len(raw),cg.pointer,len(cfg))==INVALID;dg.check(dg.data);invalid+=1
            finally:sg.close();dg.close();cg.close()
        # Old metadata refusal precedes config load: inaccessible declared
        # cfg with invalid length of input or output.
        dead=Guard(b"",True);dg=WriteGuard(b"\x91",True)
        try:
            assert fns[OPS[0]](dg.pointer,1,dead.base,65537,dead.base,8)==INVALID;dg.check(dg.data)
            assert fns[OPS[0]](dead.base,262145,dead.base,0,dead.base,8)==INVALID
        finally:dead.close();dg.close()
        # Omit NP from fixed wrapper flags; old dynamic escaped function
        # still has its original caller-supplied flags, both actual fixed
        # wrapper paths detect changed treatment of printable A.
        needle=b'flags:u64 = const() {"value":31}';assert src.count(needle)==2
        md=d/"wrong-flags";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'flags:u64 = const() {"value":15}'),md)
        assert mb["caller_object_sha256"]!=build["caller_object_sha256"] and mb["provider_object_sha256"]==build["provider_object_sha256"]
        g=Guard(b"A\0",True);cfg=Guard(b"",True)
        for op in OPS[2:]:
            dg=WriteGuard(b"\x91"*8,True)
            try:
                got=mf[op](dg.pointer,8,g.pointer,2,cfg.pointer,0)
                expected=b"\\101\\0" if op==OPS[2] else b"\\101"
                assert got==len(expected);dg.check(expected+b"\x91"*(8-len(expected)))
                assert core.model(g.data if op==OPS[2] else b"A",dg.data,31,None)[0]!=got
            finally:dg.close()
        g.close();cfg.close()
        total=count+sum(counts.values())
        report={"status":"PASS","scope":"ordinary selected common escape core, three header wrappers, historic source retained","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"historical_source_sha256":old["source_sha256"],"compiler_sha256":COMPILER_SHA,
                "header_sha256":core.HEADER_SHA,"build":build,"original_c_sha256":csha,"original_references":creports,
                "old_valid_rows":count,"old_result_stream_sha256":stream.hexdigest(),"old_truncated_rows":trunc,
                "new_valid_rows_by_export":counts,"new_result_stream_sha256":{k:v.hexdigest() for k,v in streams.items()},
                "valid_rows":total,"original_c_comparisons":total*len(refs),"invalid_unchanged_rows":invalid,
                "old_metadata_refusal_noaccess_rows":2,"wrong_flags_object_sha256":mb["caller_object_sha256"],
                "compiled_wrong_fixed_flags_rejected":True}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"old_rows":count,"new_rows":counts,"original_c_comparisons":total*len(refs)}))
if __name__=="__main__":main()
