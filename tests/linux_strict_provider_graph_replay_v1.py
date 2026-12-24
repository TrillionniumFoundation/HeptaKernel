#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay already-existing main kstrto case rosters in the new ordinary graph."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
import linux_match_unsigned_native_v1 as unsigned
import linux_match_token_native_v1 as token
import linux_kstrtoull_v1_cases as ull_cases
import linux_kstrto32_v1_cases as int_cases
import re,hashlib,struct

OPS=("kstrtoull","kstrtouint","kstrtoint")
EINVAL=(-22)&MASK;ERANGE=(-34)&MASK

def cbuild(d):
    unsigned.cbuild(d)
    ks=locked(token.KSTR,token.KSTR_SHA,token.KSTR_BLOB)
    defs=[]
    for n in ("kstrtoll","kstrtoint"):
        at=ks.index("int "+n+"(");end=ks.index("\n}",at)+2;defs.append(ks[at:end])
    c=d/"original.c";c.write_text(c.read_text()+"\n#define kstrtoll original_kstrtoll\n#define kstrtoint original_kstrtoint\n"+"\n".join(defs))
    refs=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        p=d/(f"strict{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(unsigned.parser.BASE/"include"),"-I"+str(unsigned.search.BASE/"include"),str(c),str(unsigned.search.TABLE),"-o",str(p))
        lib=C.CDLL(str(p));refs.append({})
        for op in OPS:
            f=getattr(lib,"original_"+op);f.argtypes=[P,C.c_uint,P];f.restype=C.c_int;refs[-1][op]=f
    return refs

def model(op,data,base,old):
    width=8 if op=="kstrtoull" else 4
    base=base&0xffffffff
    if len(old)!=width or not 1<=len(data)<=4096 or base>16 or b"\0" not in data:return EINVAL,old,False
    text=data.split(b"\0",1)[0];negative=False
    if text.startswith(b"+"):text=text[1:]
    elif op=="kstrtoint" and text.startswith(b"-"):text=text[1:];negative=True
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
    if op=="kstrtoint":
        if negative:value=-value
        if not -(1<<31)<=value<(1<<31):return ERANGE,old,True
    elif value>=1<<(width*8):return ERANGE,old,True
    return 0,(value&((1<<(width*8))-1)).to_bytes(width,"little"),True

def replay(fns,d):
    refs=cbuild(d);counts={op:0 for op in OPS};c_count=0;malformed=0;streams={op:hashlib.sha256() for op in OPS}
    for i,case in enumerate((*ull_cases.selected_cases(),*int_cases.selected_cases())):
        op=case.entry.removeprefix("native_linux_").removesuffix("_v1")
        data,base,old=case.captured,case.raw_base,case.output
        rc,want,c_valid=model(op,data,base,old)
        sg=Guard(data,bool(i&1),i%8);dg=WriteGuard(old,not bool(i&1),i%8)
        try:
            got=fns[op](sg.pointer,len(data),base,dg.pointer,len(old))
            assert got==rc,(case.name,op,got,rc);dg.check(want)
            counts[op]+=1
            if c_valid:
                for ref in refs:
                    rd=WriteGuard(old,not bool(i&1),i%8)
                    try:
                        actual=ref[op](sg.pointer,base&0xffffffff,rd.pointer)&MASK
                        assert actual==rc,(case.name,op,actual,rc);rd.check(want);c_count+=1
                    finally:rd.close()
            else:malformed+=1
            streams[op].update(struct.pack("<QQ",rc,len(want)));streams[op].update(want)
        finally:sg.close();dg.close()
    return {"existing_main_case_rows_by_export":counts,"native_calls":sum(counts.values()),"original_c_comparisons":c_count,
            "adapter_only_rows":malformed,"result_stream_sha256":{op:h.hexdigest() for op,h in streams.items()}}
