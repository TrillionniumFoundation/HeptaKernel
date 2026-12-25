#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary exact original Linux glob matching, no actual filesystem paths."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,elf_sections
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import argparse,hashlib,json,re,random,struct,tempfile,itertools
from pathlib import Path
BASE=ROOT/"tests/linux_reference/glob_locked"
ORIGINAL=BASE/"lib/glob.c";ORIGINAL_SHA="cc6839be18d762ce5f23fc30c67a3a441d25ac9cc5618fe6c3c95f548de9f1ff";ORIGINAL_BLOB="c80d9dd736b4f928cc6a6646a616eb7d4844673e"
HEADER=BASE/"include/linux/glob.h";HEADER_SHA="9b00eeea75caa1fed7b687b6d3383d473bebd361e9e899b869520629e1e7ff9c";HEADER_BLOB="91595e750936e515ba0d829c53b31f89cd2fb943"
SOURCE=ROOT/"src/linux_glob_v1.hepta";COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
OPS=("glob_match","glob_match_len")
assert __debug__

def cbuild(d):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);locked(HEADER,HEADER_SHA,HEADER_BLOB)
    defs=[]
    for name,typ in (("glob_match_str","static bool __pure "),("glob_match","bool __pure "),("glob_match_len","bool __pure ")):
        m=re.search(r"^"+typ+name+r"\([^;{}]+?\)\n\{",raw,re.M);assert m
        at=m.start();end=raw.index("\n}",at)+2;defs.append(raw[at:end])
    c=d/"original.c";c.write_text("#include <stdbool.h>\n#include <stddef.h>\n#define __pure\n#define fallthrough __attribute__((fallthrough))\n"
         "#define glob_match original_glob_match\n#define glob_match_len original_glob_match_len\n"+"\n".join(defs))
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        p=d/(f"ref{len(refs)}.so");run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",str(c),"-o",str(p))
        lib=C.CDLL(str(p));a=lib.original_glob_match;b=lib.original_glob_match_len
        a.argtypes=[P,P];b.argtypes=[P,P,U];a.restype=b.restype=C.c_bool
        refs.append(dict(zip(OPS,(a,b))));reports.append({"opt":opt,"signed_char":signed,"sha256":sha(p.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    raw=native(comp,src);sec=elf_sections(raw);records=abi_records(sec[".hia.abi"][1],2)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[6,6],"result":1,"effects":10} for op in OPS]
    p=d/"glob.o";p.write_bytes(raw);assert not re.findall(r"\bR_X86_64_\w+",run("readelf","-Wr",str(p)).decode())
    so=link(d,[p],"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,P,U];f.restype=U;fns[op]=f
    return fns,{"object_sha256":sha(raw),"abi":records,"linked_relocations":0,"linked_sha256":sha(so.read_bytes())}

def tokenize(pattern):
    p=pattern.split(b"\0",1)[0];out=[];i=0
    while i<len(p):
        ch=p[i];i+=1
        if ch==42:out.append(("star",None))
        elif ch==63:out.append(("any",None))
        elif ch==92:
            if i==len(p):break # original escaped terminating NUL
            out.append(("set",{p[i]}));i+=1
        elif ch!=91:out.append(("set",{ch}))
        else:
            j=i;inversion=j<len(p) and p[j]==33
            if inversion:j+=1
            values=set();closed=False
            # First span is real even when it begins with ']'.
            while j<len(p):
                start=p[j];j+=1;finish=start
                if j<len(p) and p[j]==45 and (j+1==len(p) or p[j+1]!=93):
                    if j+1==len(p):break
                    finish=p[j+1];j+=2
                values.update(range(start,finish+1))
                if j<len(p) and p[j]==93:
                    closed=True;j+=1;break
            if not closed:out.append(("set",{91}))
            else:
                if inversion:values=set(range(256))-values
                out.append(("set",values));i=j
    return out

def model(p,s):
    words=tokenize(p);s=s.split(b"\0",1)[0]
    old=[True]+[False]*len(s)
    for kind,chars in words:
        cur=[False]*(len(s)+1)
        if kind=="star":
            cur[0]=old[0]
            for j in range(1,len(s)+1):cur[j]=old[j] or cur[j-1]
        else:
            for j,x in enumerate(s,1):cur[j]=old[j-1] and (kind=="any" or x in chars)
        old=cur
    return int(old[-1])

def check(fns,refs,op,p,s,end,pad):
    pg=Guard(p,end,pad);sg=Guard(s,not end,pad)
    try:
        want=model(p,s);got=fns[op](pg.pointer,len(p),sg.pointer,len(s))
        assert got==want,(op,p[:30],s[:30],got,want)
        for r in refs:
            actual=r[op](pg.pointer,sg.pointer) if op==OPS[0] else r[op](pg.pointer,sg.pointer,len(s))
            assert actual==bool(want),(op,p[:30],s[:30],actual,want)
        return want
    finally:pg.close();sg.close()

def corpus():
    pats=[bytes(x)+b"\0" for n in range(5) for x in itertools.product(b"ab*?[]\\",repeat=n)]
    words=[bytes(x) for n in range(5) for x in itertools.product(b"ab",repeat=n)]
    for i,p in enumerate(pats):
        for j,s in enumerate(words):
            yield OPS[0],p,s+b"\0",bool((i+j)%2),0
            yield OPS[1],p,s,bool((i+j)%2),0
    pats=(b"[a-z]",b"[!a-z]",b"[^a-z]",b"[]]",b"[!]]",b"[a-]",b"[-]",b"[a-b-c]",b"[z-a]",b"[a--]",
          b"[",b"[a",b"[!",b"[a-",b"[]",b"[a-b",b"[!]","[é-ÿ]".encode("latin-1"),b"[\x80-\xff]",b"[!\x80-\xff]",
          b"\\",b"\\*",b"\\?",b"\\[",b"\\\\",b"*\\",b"*[*]?",b"*.[ch]",b"[a-z]*",b"*a[!b]",b".*")
    for raw in pats:
        for x in range(256):
            for s in (bytes([x]),bytes([x])+b"ab"):
                yield OPS[0],raw+b"\0",s+b"\0",True,0
                yield OPS[1],raw+b"\0",s,True,0
    rng=random.Random(24122540)
    for i in range(4096):
        p=bytes(rng.choice(b"abc*?[]!^-\\\x80\xff") for _ in range(i%34))+b"\0"
        raw=rng.randbytes(i%31)
        yield OPS[0],p,raw+b"\0",bool(i&1),i%8
        yield OPS[1],p,raw,bool(i&1),i%8
    for n in (127,128,129,1023,4095):
        for p,s in ((b"*a\0",b"b"*n),(b"*a\0",b"b"*(n-1)+b"a"),(b"?"*n+b"\0",b"a"*n),(b"*"*n+b"\0",b"a")):
            yield OPS[0],p,s+b"\0",True,0
            yield OPS[1],p,s,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256()
        for row in corpus():
            rc=check(fns,refs,*row);counts[row[0]]+=1;stream.update(struct.pack("<Q",rc))
        # In the original bounded variant even a virtual NUL does not
        # read an inaccessible zero-length source; trailing star returns.
        dead=Guard(b"",True);g=Guard(b"*\0",True)
        try:
            assert fns[OPS[1]](g.pointer,2,dead.base,0)==1
            assert all(r[OPS[1]](g.pointer,dead.base,0) for r in refs)
        finally:dead.close();g.close()
        for p,s,want in ((b"*\0",b"A",1),(b"x",b"y",0)):
            pg=Guard(p,True);sg=Guard(s,True)
            try:assert fns[OPS[0]](pg.pointer,len(p),sg.pointer,len(s))==want;assert all(r[OPS[0]](pg.pointer,sg.pointer)==bool(want) for r in refs)
            finally:pg.close();sg.close()
        invalid=0
        for op,p,s in ((OPS[0],b"a\0",b"a"),(OPS[0],b"*",b"b\0"),(OPS[1],b"[a",b"a"),
                       (OPS[1],b"\\",b"a"),(OPS[1],b"a"*4097,b"")):
            pg=Guard(p,True);sg=Guard(s,True)
            try:assert fns[op](pg.pointer,len(p),sg.pointer,len(s))==INVALID;invalid+=1
            finally:pg.close();sg.close()
        needle=b'fin_wrong:bool = compare.eq(fin_match,fin_inverted)';assert src.count(needle)==1
        md=d/"wrong-class";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'fin_wrong:bool = compare.ne(fin_match,fin_inverted)'),md)
        assert mb["object_sha256"]!=build["object_sha256"]
        pg=Guard(b"[!a]\0",True);sg=Guard(b"b\0",True)
        try:
            assert mf[OPS[0]](pg.pointer,5,sg.pointer,2)==0
            assert model(pg.data,sg.data)==1 and all(r[OPS[0]](pg.pointer,sg.pointer) for r in refs)
        finally:pg.close();sg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary in-memory text glob matching only, no path or device operation","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,"header_sha256":HEADER_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,"valid_rows_by_export":counts,"valid_rows":total,
                "original_c_comparisons":total*len(refs),"original_noaccess_or_early_return_controls":3,"malformed_rows":invalid,
                "compiled_wrong_class_inversion_rejected":True,"wrong_class_object_sha256":mb["object_sha256"],"result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs)}))
if __name__=="__main__":main()
