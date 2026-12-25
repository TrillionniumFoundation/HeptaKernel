#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary memparse and get_option value/offset parsing; no actual option execution."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard,SOURCE as COPY
from linux_ordinary_graph_builder_v1 import build_graph
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
import linux_match_token_native_v1 as token
import linux_match_signed_native_v1 as simple
import linux_string_compare_native_v1 as strlen_provider
import linux_hex_native_v1 as hexlib
import argparse,hashlib,json,re,random,struct,tempfile
from pathlib import Path
BASE=ROOT/"tests/linux_reference/cmdline_locked"
ORIGINAL=BASE/"lib/cmdline.c";ORIGINAL_SHA="ab8dea19d720ea8ea974a090e63f927ac7f8d2a37241732875b8b5abbbf1083e";ORIGINAL_BLOB="40b98d943a9ae5e670fb2912174b65c2eb43ce0a"
OVERFLOW=BASE/"include/linux/overflow.h";OVERFLOW_SHA="2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d";OVERFLOW_BLOB="a8cb6319b4fb7cffea42067464e4de817f8c3761"
SOURCE=ROOT/"src/linux_cmdline_values_v1.hepta";COMPILER_SHA=token.COMPILER_SHA
OPS=("memparse","get_option")
assert __debug__

def cbuild(d):
    token.cbuild(d)
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);overflow=locked(OVERFLOW,OVERFLOW_SHA,OVERFLOW_BLOB)
    macro_start=overflow.index("#define check_shl_overflow(");macro_end=overflow.index("\n}))",macro_start)+4
    macro=overflow[macro_start:macro_end]
    defs=[]
    for name,typ in (("get_option","int "),("memparse","unsigned long long ")):
        at=raw.index(typ+name+"(");end=raw.index("\n}",at)+2;defs.append(raw[at:end])
    c=d/"original.c";c.write_text(c.read_text()+"\n#define likely(x) (x)\n#define fallthrough __attribute__((fallthrough))\n#define __must_check_overflow(x) (x)\n"+macro
      +"\n#define get_option original_get_option\n#define memparse original_memparse\n"+"\n".join(defs))
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        p=d/(f"cmdline{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(token.parser.BASE/"include"),"-I"+str(token.search.BASE/"include"),str(c),str(token.search.TABLE),"-o",str(p))
        lib=C.CDLL(str(p));m=lib.original_memparse;m.argtypes=[P,C.POINTER(P)];m.restype=U
        g=lib.original_get_option;g.argtypes=[C.POINTER(P),P];g.restype=C.c_int
        refs.append(dict(zip(OPS,(m,g))));reports.append({"opt":opt,"signed_char":signed,"sha256":sha(p.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    # Original pinned provider objects from the exact tested ordinary graph.
    old=json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v7.json").read_text())
    pins={r["module"]:r for r in old["selected_modules"]}
    names=("linux_simple_number_v1","linux_string_cstr_v1","linux_hex_digit_v1","linux_string_write_v1")
    rows=[]
    for n in names:
        source=(ROOT/"src"/(n+".hepta")).read_bytes();r=pins[n]
        rows.append({"module":n,"source":source,"source_sha256":r["source_sha256"],"object_sha256":r["object_sha256"]})
    raw=native(comp,src);rows.append({"module":"linux_cmdline_values_v1","source":src,"source_sha256":sha(src),"object_sha256":sha(raw)})
    fns,build=build_graph(comp,rows,d,14,6)
    return {op:fns["native_linux_"+op+"_v1"] for op in OPS},build

def model_mem(data,old):
    if len(old)<8 or len(data)>4096 or b"\0" not in data:return INVALID,old
    end,value=simple.simple_model(data,0,0,False)
    suffix=data[end:end+1].lower()
    shifts={b"k":10,b"m":20,b"g":30,b"t":40,b"p":50,b"e":60}
    if end and suffix in shifts:value=min(value<<shifts[suffix],MASK);end+=1
    return end,value.to_bytes(8,"little")+old[8:]

def model_get(data,old,scratch):
    if len(data)>4096:return INVALID,old,scratch
    if not data or data[0]==0:return 0,old,scratch
    if len(scratch)!=8 or 0<len(old)<4 or b"\0" not in data:return INVALID,old,scratch
    end,value=simple.simple_model(data,0,0,True);raw=value.to_bytes(8,"little");out=raw[:4]+old[4:] if old else old
    before=1 if data.startswith(b"-") else 0
    if end==before:state=0
    elif data[end]==44:state=2;end+=1
    elif data[end]==45:state=3
    else:state=1
    return (end<<2)|state,out,raw

def check_mem(fns,refs,data,old,end,pad):
    sg=Guard(data,end,pad);dg=WriteGuard(old,not end,pad)
    try:
        off,want=model_mem(data,old);assert off!=INVALID
        got=fns["memparse"](sg.pointer,len(data),dg.pointer,len(old))
        assert got==off,(data[:64],got,off);dg.check(want)
        value=int.from_bytes(want[:8],"little")
        for r in refs:
            ep=P();actual=r["memparse"](sg.pointer,C.byref(ep))
            assert (actual,ep.value-sg.pointer)==(value,off),(data[:64],actual,ep.value-sg.pointer,value,off)
            assert r["memparse"](sg.pointer,None)==value
        return off,want
    finally:sg.close();dg.close()

def check_get(fns,refs,data,old,scratch,end,pad):
    sg=Guard(data,end,pad);dg=WriteGuard(old,not end,pad);wg=WriteGuard(scratch,end,pad)
    try:
        rc,want,ww=model_get(data,old,scratch);assert rc!=INVALID
        got=fns["get_option"](sg.pointer,len(data),dg.pointer,len(old),wg.pointer,len(scratch))
        assert got==rc,(data[:64],got,rc);dg.check(want);wg.check(ww)
        for r in refs:
            rd=WriteGuard(old,not end,pad)
            try:
                sp=P(sg.pointer if data else None)
                actual=r["get_option"](C.byref(sp),rd.pointer if old else None)
                offset=sp.value-sg.pointer if data else 0
                assert (offset<<2)|actual==rc;rd.check(want)
            finally:rd.close()
        return rc,want,ww
    finally:sg.close();dg.close();wg.close()

def mem_corpus():
    seed=(b"",b"+",b"-",b"0",b"1",b"0x",b"0x1",b"08",b"09",b"077",b"0Xff",b"18446744073709551615",
          b"18446744073709551616",b"18446744073709551616x",b"0x10000000000000000",b"1.5",b" 1",b"\xff",
          b"17",b"18",b"15",b"16",b"16383",b"16384",b"16777215",b"16777216",b"18014398509481983")
    for raw in seed:
        for byte in range(256):
            yield raw+bytes([byte])+b"tail\0",b"\x91"*12,True,0
    for letter,shift in zip(b"KMGTPE",(10,20,30,40,50,60)):
        for value in (0,1,MASK>>shift,(MASK>>shift)+1,MASK):
            for suf in (bytes([letter]),bytes([letter+32]),b""):
                yield str(value).encode()+suf+b"!\0",b"\x91"*8,True,0
    rng=random.Random(24122541)
    for i in range(4096):
        raw=rng.choice(seed) if i%3 else str(rng.getrandbits(i%70)).encode()
        raw+=rng.choice((b"K",b"m",b"G",b"T",b"P",b"E",b"?",rng.randbytes(i%10)))
        yield raw+b"\0",b"\x91"*(8+i%9),bool(i&1),i%8

def get_corpus():
    seed=(b"",b"-",b"+",b"0",b"-0",b"0x",b"-0x",b"0Xff",b"08",b"09",b"-09",b"123",b"123x",b"1,2",b"1-2",b"-1,-2",
      b"18446744073709551615",b"18446744073709551616",b"-18446744073709551616",b"2147483648",b"-2147483649",
      b"1\0tail",b"0xK",b"-x",b"-,,",b"\xff")
    for raw in seed:
        for byte in range(256):
            for old in (b"",b"\x91"*8):
                yield raw+bytes([byte])+b"tail\0",old,b"\x83"*8,True,0
    rng=random.Random(24122542)
    for i in range(4096):
        raw=rng.choice(seed) if i%2 else rng.randbytes(i%41)
        if i%3:raw+=rng.choice((b",",b"-",b"x"))
        yield raw+b"\0",b"" if i%4==0 else b"\x91"*(4+i%9),rng.randbytes(8),bool(i&1),i%8
    for raw in (b"",b"\0",b"\0tail"):
        for old in (b"",b"\x91"*4):
            yield raw,old,b"\x83"*8,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};stream=hashlib.sha256();states=[0,0,0,0];optional=0
        for row in mem_corpus():
            off,want=check_mem(fns,refs,*row);counts[OPS[0]]+=1;stream.update(struct.pack("<QQ",off,len(want)));stream.update(want)
        for row in get_corpus():
            rc,want,ww=check_get(fns,refs,*row);counts[OPS[1]]+=1;states[rc&3]+=1;optional+=int(not row[1])
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+ww)
        invalid=0
        for data,old in ((b"1",b"\x91"*8),(b"1\0",b"\x91"*7),(b"0"*4096+b"\0",b"\x91"*8)):
            sg=Guard(data,True);dg=WriteGuard(old,True)
            try:assert fns[OPS[0]](sg.pointer,len(data),dg.pointer,len(old))==INVALID;dg.check(old);invalid+=1
            finally:sg.close();dg.close()
        for data,old,ws in ((b"1",b"\x91"*4,b"\x83"*8),(b"1\0",b"\x91"*3,b"\x83"*8),(b"1\0",b"\x91"*4,b"\x83"*7)):
            sg=Guard(data,True);dg=WriteGuard(old,True);wg=WriteGuard(ws,True)
            try:assert fns[OPS[1]](sg.pointer,len(data),dg.pointer,len(old),wg.pointer,len(ws))==INVALID;dg.check(old);wg.check(ws);invalid+=1
            finally:sg.close();dg.close();wg.close()
        dead=Guard(b"",True);z=Guard(b"\0",True)
        try:
            assert fns[OPS[1]](dead.base,0,dead.base,0,dead.base,0)==0
            assert fns[OPS[1]](z.pointer,1,dead.base,0,dead.base,0)==0
            for r in refs:
                for p in (None,z.pointer):
                    sp=P(p);assert r[OPS[1]](C.byref(sp),dead.base)==0
        finally:dead.close();z.close()
        a=b'v10:u64 = const() {"value":10}';b=b's_state:u64 = select(s_isc,s_two,s_state1)'
        assert src.count(a)==src.count(b)==1
        mutated=src.replace(a,b'v10:u64 = const() {"value":20}').replace(b,b's_state:u64 = select(s_isc,s_three,s_state1)')
        md=d/"wrong-values";md.mkdir();mf,mb=hbuild(comp,mutated,md)
        expected={r["module"]:r["object_sha256"] for r in build["modules"]};changed={r["module"]:r["object_sha256"] for r in mb["modules"]}
        assert [n for n in expected if expected[n]!=changed[n]]==["linux_cmdline_values_v1"]
        g=Guard(b"2K\0",True);dg=WriteGuard(b"\x91"*8,True)
        try:
            assert mf[OPS[0]](g.pointer,3,dg.pointer,8)==2;dg.check((2<<20).to_bytes(8,"little"))
            assert model_mem(g.data,dg.data)[1]==(2<<10).to_bytes(8,"little")
        finally:g.close();dg.close()
        g=Guard(b"1,\0",True);dg=WriteGuard(b"\x91"*4,True);wg=WriteGuard(b"\x83"*8,True)
        try:
            assert mf[OPS[1]](g.pointer,3,dg.pointer,4,wg.pointer,8)==(2<<2)|3
            dg.check(b"\x01\0\0\0");wg.check(b"\x01"+b"\0"*7)
            assert model_get(g.data,dg.data,b"\x83"*8)[0]==(2<<2)|2
        finally:g.close();dg.close();wg.close()
        total=sum(counts.values());c_total=(2*counts[OPS[0]]+counts[OPS[1]])*len(refs)
        report={"status":"PASS","scope":"ordinary numeric text memparse and get_option offsets only, no options applied","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,"overflow_header_sha256":OVERFLOW_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":total,"original_c_comparisons":c_total,
                "get_option_return_counts":states,"get_option_optional_value_rows":optional,"memparse_null_retptr_original_controls":counts[OPS[0]]*len(refs),
                "malformed_unchanged_rows":invalid,"original_null_empty_noaccess_controls":2,
                "compiled_wrong_suffix_and_separator_rejected":True,"wrong_caller_object_sha256":changed["linux_cmdline_values_v1"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":c_total,"states":states}))
if __name__=="__main__":main()
