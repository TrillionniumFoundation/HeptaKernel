#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary text wildcard and bounded substring copying."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,extract
from linux_string_write_native_v1 import WriteGuard,SOURCE as COPY_SOURCE
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_string_native_v1 as strings
import argparse,hashlib,json,re,random,struct,subprocess,tempfile,itertools
from pathlib import Path
BASE=ROOT/"tests/linux_reference/parser_locked"
ORIGINAL=BASE/"lib/parser.c";ORIGINAL_SHA="85e9d6941d8086812db4da4564b7bf4816dd9899238adb956536e8b136786db8";ORIGINAL_BLOB="62da0ac0d4389e05c86a9e1f56937bc6d804cc7b"
HEADER=BASE/"include/linux/parser.h";HEADER_SHA="fa6e1dcd38689822e55d507917352668331013861381006ed441d9ce94210724";HEADER_BLOB="dd79f45a37b89b5631777227d808807eca17b8d2"
SOURCE=ROOT/"src/linux_parser_basic_v1.hepta";COMPILER_SHA=strings.COMPILER_SHA
OPS=("match_wildcard","match_strlcpy")
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);locked(HEADER,HEADER_SHA,HEADER_BLOB)
    string=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB)
    defs=[extract(string,"memcpy")]
    for name,typ in (("match_wildcard","bool "),("match_strlcpy","size_t ")):
        at=raw.index(typ+name+"(");end=raw.index("\n}",at)+2;defs.append(raw[at:end])
    c=d/"original.c";c.write_text("#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\ntypedef uint64_t u64;\n"
         "#define memcpy original_memcpy\n#define match_wildcard original_match_wildcard\n#define match_strlcpy original_match_strlcpy\n#include <linux/parser.h>\n"
         +"\n".join(defs)+"\nsize_t original_copy(char *dst,char *src,size_t n,size_t cap){substring_t sub={.from=src,.to=src+n};return original_match_strlcpy(dst,&sub,cap);}\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"ref{len(refs)}.so");run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(BASE/"include"),str(c),"-o",str(so))
        lib=C.CDLL(str(so));wild=lib.original_match_wildcard;wild.argtypes=[P,P];wild.restype=C.c_bool
        copy=lib.original_copy;copy.argtypes=[P,P,U,U];copy.restype=U
        refs.append(dict(zip(OPS,(wild,copy))));reports.append({"opt":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    raw=native(comp,src);praw=native(comp,COPY_SOURCE.read_bytes())
    selected=json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v5.json").read_text())
    assert sha(praw)==next(r["object_sha256"] for r in selected["selected_modules"] if r["module"]=="linux_string_write_v1")
    caller=d/"caller.o";caller.write_bytes(raw);provider=d/"copy.o";provider.write_bytes(praw);ap=d/"caller.abi"
    run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),3)
    assert records==[
        {"kind":2,"name":"native_linux_match_wildcard_v1","parameters":[6,6],"result":1,"effects":10},
        {"kind":2,"name":"native_linux_match_strlcpy_v1","parameters":[7,6],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_memcpy_v1","parameters":[7,6,1],"result":1,"effects":14}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_memcpy_v1"] and len(re.findall(r"\bR_X86_64_\w+",rel))==1
    r=subprocess.run(["ld","-shared","--no-undefined",str(caller),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
    assert r.returncode
    so=link(d,[caller,provider],"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,P,U];f.restype=U;fns[op]=f
    return fns,{"caller_object_sha256":sha(raw),"provider_object_sha256":sha(praw),"abi":records,"import_relocations":targets,
                "linked_relocations":0,"missing_provider_refused":True,"linked_sha256":sha(so.read_bytes())}

def wildcard_model(p,s):
    p=p.split(b"\0",1)[0];s=s.split(b"\0",1)[0]
    # Independent dynamic programming recurrence, not greedy backtracking.
    old=[True]+[False]*len(s)
    for x in p:
        cur=[False]*(len(s)+1)
        if x==42:
            cur[0]=old[0]
            for j in range(1,len(s)+1):cur[j]=old[j] or cur[j-1]
        else:
            for j,y in enumerate(s,1):cur[j]=old[j-1] and (x==63 or x==y)
        old=cur
    return int(old[-1])

def check_wild(fns,refs,p,s,end,pad):
    pg=Guard(p,end,pad);sg=Guard(s,not end,pad)
    try:
        want=wildcard_model(p,s);rc=fns[OPS[0]](pg.pointer,len(p),sg.pointer,len(s))
        assert rc==want,(p[:20],s[:20],rc,want)
        for r in refs:assert r[OPS[0]](pg.pointer,sg.pointer)==bool(want)
        return rc
    finally:pg.close();sg.close()

def check_copy(fns,refs,src,old,end,pad):
    sg=Guard(src,end,pad);dg=WriteGuard(old,not end,pad)
    try:
        copied=src[:len(old)-1]+b"\0" if old else b""
        expected=copied+old[len(copied):];rc=fns[OPS[1]](dg.pointer,len(old),sg.pointer,len(src))
        assert rc==len(src);dg.check(expected)
        for r in refs:
            rd=WriteGuard(old,not end,pad)
            try:assert r[OPS[1]](rd.pointer,sg.pointer,len(src),len(old))==len(src);rd.check(expected)
            finally:rd.close()
        return rc,expected
    finally:sg.close();dg.close()

def wild_corpus():
    pats=[bytes(x)+b"\0" for n in range(6) for x in itertools.product(b"ab*?",repeat=n)]
    words=[bytes(x)+b"\0" for n in range(7) for x in itertools.product(b"ab",repeat=n)]
    for i,p in enumerate(pats):
        for j,s in enumerate(words):yield p,s,bool((i+j)%2),0
    for x in range(256):
        for p in (b"?\0",b"*\0",bytes([x])+b"\0",b"*a\0"):
            yield p,bytes([x])+b"\0",True,0
    rng=random.Random(24122532)
    for i in range(4096):
        p=bytes(rng.choice(b"abc*?\xff\xa0") for _ in range(i%33))+b"\0"
        s=rng.randbytes(i%37)+b"\0"
        yield p,s,bool(i&1),i%8
    for n in (127,128,129,1023,4095):
        for p,s in ((b"*a\0",b"x"*n+b"\0"),(b"*a\0",b"x"*(n-1)+b"a\0"),
                    (b"?"*n+b"\0",b"a"*n+b"\0"),(b"*"*n+b"\0",b"a\0")):
            yield p,s,True,0

def copy_corpus():
    rng=random.Random(24122533)
    for n in range(257):
        src=rng.randbytes(n)
        for cap in (0,1,2,max(0,n-1),n,n+1,n+2,n+17):
            yield src,b"\x91"*cap,bool((cap+n)%2),0
    for n in (127,128,129,4095,4096,4097,65535,65536,65537,65538):
        src=rng.randbytes(n)
        for cap in (0,1,16,4096,min(n+1,65537)):
            yield src,b"\x91"*cap,True,0
    for i in range(2000):
        n=rng.randrange(512);src=rng.randbytes(n);cap=rng.randrange(520)
        yield src,b"\x91"*cap,bool(i&1),i%8

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};streams={op:hashlib.sha256() for op in OPS}
        for row in wild_corpus():
            rc=check_wild(fns,refs,*row);counts[OPS[0]]+=1;streams[OPS[0]].update(struct.pack("<Q",rc))
        for row in copy_corpus():
            rc,want=check_copy(fns,refs,*row);counts[OPS[1]]+=1;streams[OPS[1]].update(struct.pack("<QQ",rc,len(want)));streams[OPS[1]].update(want)
        # Actual early original return before the absent terminator.
        for p,s,want in ((b"*\0",b"A",1),(b"a",b"b",0),(b"",b"\0",None)):
            pg=Guard(p,True);sg=Guard(s,True)
            try:
                rc=fns[OPS[0]](pg.pointer,len(p),sg.pointer,len(s))
                if want is not None:
                    assert rc==want;assert all(r[OPS[0]](pg.pointer,sg.pointer)==bool(want) for r in refs)
                else:assert rc==INVALID
            finally:pg.close();sg.close()
        # Malformed view actually requires a read beyond its boundary.
        invalid=1
        for p,s in ((b"a\0",b"a"),(b"*",b"b"),(b"a\0"*2049,b"\0")):
            pg=Guard(p,True);sg=Guard(s,True)
            try:assert fns[OPS[0]](pg.pointer,len(p),sg.pointer,len(s))==INVALID;invalid+=1
            finally:pg.close();sg.close()
        sg=Guard(b"x"*65537,True);dg=WriteGuard(b"\x91"*65538,True)
        try:assert fns[OPS[1]](dg.pointer,len(dg.data),sg.pointer,len(sg.data))==INVALID;dg.check(dg.data);invalid+=1
        finally:sg.close();dg.close()
        dead=Guard(b"",True);dg=WriteGuard(b"\x91",True)
        try:
            assert fns[OPS[1]](dead.base,0,dead.base,65537)==65537
            assert fns[OPS[1]](dg.pointer,1,dead.base,65537)==65537;dg.check(b"\0")
            for r in refs:
                assert r[OPS[1]](dead.base,dead.base,65537,0)==65537
                assert r[OPS[1]](dg.pointer,dead.base,65537,1)==65537;dg.check(b"\0")
        finally:dead.close();dg.close()
        # Wrong star backtracking advances two bytes, missing a match.
        needle=b'bt_one:u64 = const() {"value":1}';assert src.count(needle)==1
        md=d/"wrong-star";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'bt_one:u64 = const() {"value":2}'),md)
        assert mb["caller_object_sha256"]!=build["caller_object_sha256"] and mb["provider_object_sha256"]==build["provider_object_sha256"]
        pg=Guard(b"*a\0",True);sg=Guard(b"ba\0",True)
        try:
            assert mf[OPS[0]](pg.pointer,3,sg.pointer,3)==0
            assert wildcard_model(pg.data,sg.data)==1 and all(r[OPS[0]](pg.pointer,sg.pointer) for r in refs)
        finally:pg.close();sg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary wildcard text and bounded substring copy only","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,"header_sha256":HEADER_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":total,"original_c_comparisons":total*len(refs),
                "malformed_rows":invalid,"original_early_return_guard_rows":2,"original_substring_noaccess_rows":2,
                "compiled_wrong_star_rejected":True,"wrong_star_object_sha256":mb["caller_object_sha256"],
                "result_stream_sha256":{k:v.hexdigest() for k,v in streams.items()}}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs)}))
if __name__=="__main__":main()
