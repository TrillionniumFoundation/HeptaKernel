#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary caller-memory text membership, splitting and offsets; never apply options."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v1 import build_graph
from linux_sized_strscpy_native_v1 import locked
import linux_cmdline_values_native_v1 as values
import linux_match_token_native_v1 as token
import linux_string_helpers_native_v1 as helpers
import linux_ctype_native_v1 as ctype
import argparse,hashlib,json,re,random,struct,tempfile
from pathlib import Path
SOURCE=ROOT/"src/linux_cmdline_text_v1.hepta";COMPILER_SHA=values.COMPILER_SHA
OPS=("parse_option_str","next_arg");SPACE={9,10,11,12,13,32,160}
assert __debug__

def cbuild(d):
    token.cbuild(d)
    raw=locked(values.ORIGINAL,values.ORIGINAL_SHA,values.ORIGINAL_BLOB)
    st=locked(helpers.ORIGINAL,helpers.ORIGINAL_SHA,helpers.ORIGINAL_BLOB)
    defs=[]
    for text,name,typ in ((st,"skip_spaces","char *"),(raw,"parse_option_str","bool "),(raw,"next_arg","char *")):
        at=text.index(typ+name+"(");end=text.index("\n}",at)+2;defs.append(text[at:end])
    c=d/"original.c";c.write_text(c.read_text()+"\n#define skip_spaces original_skip_spaces\n#define parse_option_str original_parse_option_str\n#define next_arg original_next_arg\n"+"\n".join(defs))
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        p=d/(f"text{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(token.parser.BASE/"include"),"-I"+str(token.search.BASE/"include"),str(c),str(token.search.TABLE),"-o",str(p))
        lib=C.CDLL(str(p));a=lib.original_parse_option_str;a.argtypes=[P,P];a.restype=C.c_bool
        b=lib.original_next_arg;b.argtypes=[P,C.POINTER(P),C.POINTER(P)];b.restype=P
        refs.append(dict(zip(OPS,(a,b))));reports.append({"opt":opt,"signed_char":signed,"sha256":sha(p.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d,mutated=None):
    old=json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v7.json").read_text())
    pins={m["module"]:m for m in old["selected_modules"]}
    rows=[]
    for name in ("linux_string_cstr_v1","linux_string_v1","linux_ctype_v1","linux_string_helpers_v1"):
        source=(ROOT/"src"/(name+".hepta")).read_bytes();r=pins[name]
        rows.append({"module":name,"source":source,"source_sha256":r["source_sha256"],"object_sha256":r["object_sha256"]})
    rows.append({"module":"linux_cmdline_text_v1","source":src,"source_sha256":sha(src),"object_sha256":sha(native(comp,src))})
    fns,build=build_graph(comp,rows,d,32,14,mutated)
    return {op:fns["native_linux_"+op+"_v1"] for op in OPS},build

def option_model(text,option):
    text=text.split(b"\0",1)[0];option=option.split(b"\0",1)[0]
    at=0
    while at<len(text):
        if text.startswith(option,at):
            at+=len(option)
            if at==len(text) or text[at]==44:return 1
        sep=text.find(b",",at)
        if sep<0:return 0
        at=sep+1
    return 0

def arg_model(data,old):
    if len(old)<16 or len(data)>4096 or b"\0" not in data:return INVALID,data,old
    out=bytearray(data);limit=data.index(0);base=1 if data.startswith(b'"') else 0
    in_quote=bool(base);quoted=in_quote;equals=0;at=base
    while at<limit:
        c=out[at]
        if c in SPACE and not in_quote:break
        if equals==0 and c==61:equals=at-base
        if c==34:in_quote=not in_quote
        at+=1
    val=MASK
    if equals:
        out[base+equals]=0;val=base+equals+1
        if out[val]==34:
            val+=1
            if out[at-1]==34:out[at-1]=0
    if quoted and at>base and out[at-1]==34:out[at-1]=0
    if out[at]:
        out[at]=0;at+=1
    while out[at] in SPACE:at+=1
    offsets=struct.pack("<QQ",base,val)+old[16:]
    return at,bytes(out),offsets

def check_option(fns,refs,text,option,end,pad):
    tg=Guard(text,end,pad);og=Guard(option,not end,pad)
    try:
        want=option_model(text,option);got=fns[OPS[0]](tg.pointer,len(text),og.pointer,len(option))
        assert got==want,(text[:32],option[:32],got,want)
        assert all(r[OPS[0]](tg.pointer,og.pointer)==bool(want) for r in refs)
        return got
    finally:tg.close();og.close()

def check_arg(fns,refs,data,old,end,pad):
    dg=WriteGuard(data,end,pad);out=WriteGuard(old,not end,pad)
    try:
        off,want,offsets=arg_model(data,old);assert off!=INVALID
        got=fns[OPS[1]](dg.pointer,len(data),out.pointer,len(old))
        assert got==off,(data[:48],got,off);dg.check(want);out.check(offsets)
        for r in refs:
            rd=WriteGuard(data,end,pad)
            try:
                param=P();val=P();actual=r[OPS[1]](rd.pointer,C.byref(param),C.byref(val))
                normalized=struct.pack("<QQ",param.value-rd.pointer,MASK if val.value is None else val.value-rd.pointer)+old[16:]
                assert (actual-rd.pointer,normalized)==(off,offsets),(data[:48],actual-rd.pointer,off,normalized,offsets)
                rd.check(want)
            finally:rd.close()
        return off,want,offsets
    finally:dg.close();out.close()

def option_corpus():
    texts=(b"",b",",b",,",b"a",b"a,",b",a",b"a,b",b"aa,bb",b"a=b,c",b"a=b,,c",b"a,b,c",b"a\0b",b"\xff,a",b"\xa0")
    options=(b"",b"a",b"aa",b"b",b"a,b",b"a=b",b"a=b,",b",",b",a",b",,",b"\xff",b"a\0b")
    for t in texts:
        for o in options:yield t+b"\0",o+b"\0",True,0
    for x in range(256):
        for p in range(5):
            t=b"a,b,c";t=t[:p]+bytes([x])+t[p+1:]
            for o in (b"",b"a",b"b",bytes([x]),b"a,b"):yield t+b"\0",o+b"\0",True,0
    rng=random.Random(24122544)
    for i in range(4096):
        t=bytes(rng.choice(b"a,b=c\xff") for _ in range(i%34))+b"\0"
        o=bytes(rng.choice(b"a,b=c\xff") for _ in range(i%9))+b"\0"
        yield t,o,bool(i&1),i%8

def arg_corpus():
    texts=(b"",b"a",b" a",b"\ta",b"a b",b"a  b",b"a=b",b"a=",b"=b",b"==b",b"=a=b",b"a=b=c",
           b'"a b" c',b'a="b c" d',b'"a=b" c',b'a="b"',b'a="',b'"',b'""',b'"a',b'a"b c"d',
           b'"a="b" c',b'a=b\xa0c',b"\0tail",b"a\0tail",b"\xff",b"a=b\n\t\r c")
    for t in texts:
        for tail in (b"",b"tail"):
            yield t+b"\0"+tail,b"\x91"*24,True,0
    for x in range(256):
        for p in range(8):
            t=b'a="b" c';t=t[:p]+bytes([x])+t[p+1:]
            yield t+b"\0",b"\x91"*16,True,0
    rng=random.Random(24122545)
    for i in range(8000):
        t=bytes(rng.choice(b'a=b\" \t\n\r\xa0\xff') for _ in range(i%65))+b"\0"+rng.randbytes(i%5)
        yield t,b"\x91"*(16+i%9),bool(i&1),i%8
    for n in (127,128,129,4094,4095):
        for t in (b"a"*n,b"a="+b"b"*(n-2),b'"'+b"a"*(n-1),b" "*n):
            yield t+b"\0",b"\x91"*16,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256();quoted=0
        for row in option_corpus():
            rc=check_option(fns,refs,*row);counts[OPS[0]]+=1;stream.update(struct.pack("<Q",rc))
        for row in arg_corpus():
            rc,want,off=check_arg(fns,refs,*row);counts[OPS[1]]+=1;quoted+=int(b'"' in row[0].split(b"\0",1)[0])
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+off)
        # Real multi-step sequence preserves original mutable contents
        # and relative offsets of every subsequent token.
        seed=b'a=1 b="two words"  "q=x" c=4\xa0end\0tail'
        dg=WriteGuard(seed,True);out=WriteGuard(b"\x91"*16,True);seq=0;at=0;state=seed
        rds=[WriteGuard(seed,True) for _ in refs]
        try:
            while state[at]!=0:
                off,want,offsets=arg_model(state[at:],b"\x91"*16);assert off>0
                got=fns[OPS[1]](dg.pointer+at,len(seed)-at,out.pointer,16);assert got==off
                state=state[:at]+want;dg.check(state);out.check(offsets)
                for r,rd in zip(refs,rds):
                    p=P();v=P();actual=r[OPS[1]](rd.pointer+at,C.byref(p),C.byref(v))
                    assert actual-rd.pointer-at==off
                    assert struct.pack("<QQ",p.value-rd.pointer-at,MASK if v.value is None else v.value-rd.pointer-at)==offsets
                    rd.check(state)
                at+=off;seq+=1
        finally:
            dg.close();out.close()
            for r in rds:r.close()
        dead=Guard(b"",True);z=Guard(b"\0",True)
        try:
            assert fns[OPS[0]](z.pointer,1,dead.base,0)==0
            assert all(not r[OPS[0]](z.pointer,dead.base) for r in refs)
        finally:dead.close();z.close()
        invalid=0
        for text,option in ((b"a",b"a\0"),(b"a\0",b"x"),(b"a"*4097,b"a\0")):
            tg=Guard(text,True);og=Guard(option,True)
            try:assert fns[OPS[0]](tg.pointer,len(text),og.pointer,len(option))==INVALID;invalid+=1
            finally:tg.close();og.close()
        for data,old in ((b"a",b"\x91"*16),(b"a\0",b"\x91"*15),(b"x"*4096+b"\0",b"\x91"*16)):
            dg=WriteGuard(data,True);out=WriteGuard(old,True)
            try:assert fns[OPS[1]](dg.pointer,len(data),out.pointer,len(old))==INVALID;dg.check(data);out.check(old);invalid+=1
            finally:dg.close();out.close()
        # Wrong equals gate and wrong actual ctype table independently
        # affect caller-owned text offset/split behavior.
        needle=b'a_unset:bool = compare.eq(a_equals,a_zero)';assert src.count(needle)==1
        md=d/"wrong-equals";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'a_unset:bool = compare.ne(a_equals,a_zero)'),md)
        expected={r["module"]:r["object_sha256"] for r in build["modules"]};changed={r["module"]:r["object_sha256"] for r in mb["modules"]}
        assert [n for n in expected if expected[n]!=changed[n]]==["linux_cmdline_text_v1"]
        dg=WriteGuard(b"a=b\0",True);out=WriteGuard(b"\x91"*16,True)
        try:
            assert mf[OPS[1]](dg.pointer,4,out.pointer,16)==3;dg.check(dg.data);out.check(struct.pack("<QQ",0,MASK))
            assert arg_model(dg.data,out.data)[2]==struct.pack("<QQ",0,2)
        finally:dg.close();out.close()
        p=ctype.SOURCE.read_bytes();table=ctype.data_table();word=int.from_bytes(table[160:168],"little")
        needle2=f't20_21_word:u64 = const() {{"value":{word}}}'.encode();assert p.count(needle2)==1
        pd=d/"wrong-space";pd.mkdir();pf,pb=hbuild(comp,src,pd,{"linux_ctype_v1":p.replace(needle2,f't20_21_word:u64 = const() {{"value":{word^32}}}'.encode())})
        pchanged={r["module"]:r["object_sha256"] for r in pb["modules"]}
        assert [n for n in expected if expected[n]!=pchanged[n]]==["linux_ctype_v1"]
        dg=WriteGuard(b"a\xa0b\0",True);out=WriteGuard(b"\x91"*16,True)
        try:
            assert pf[OPS[1]](dg.pointer,4,out.pointer,16)==3;dg.check(dg.data);out.check(struct.pack("<QQ",0,MASK))
            assert arg_model(dg.data,out.data)[0]==2
        finally:dg.close();out.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary caller-memory text membership and token splitting offsets only; no option execution","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":values.ORIGINAL_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,"valid_rows_by_export":counts,
                "valid_rows":total,"original_c_comparisons":total*len(refs),"quoted_input_rows":quoted,
                "actual_composed_sequence_steps":seq,"actual_composed_sequence_original_comparisons":seq*len(refs),
                "original_empty_text_noaccess":True,"malformed_unchanged_rows":invalid,
                "compiled_wrong_equals_rejected":True,"compiled_wrong_space_provider_rejected":True,
                "wrong_caller_object_sha256":changed["linux_cmdline_text_v1"],"wrong_ctype_object_sha256":pchanged["linux_ctype_v1"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs),"sequence_steps":seq}))
if __name__=="__main__":main()
