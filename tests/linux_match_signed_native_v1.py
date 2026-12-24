#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary permissive LP64 numeric scan and signed parser wrappers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT,extract
from linux_string_write_native_v1 import WriteGuard,SOURCE as COPY
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_parser_basic_native_v1 as parser
import linux_match_token_native_v1 as token
import linux_match_unsigned_native_v1 as unsigned
import linux_string_native_v1 as strings
import linux_string_search_native_v1 as search
import linux_string_compare_native_v1 as strlen_provider
import linux_hex_native_v1 as hexlib
import argparse,hashlib,json,re,random,struct,subprocess,tempfile
from pathlib import Path
SIMPLE=ROOT/"src/linux_simple_number_v1.hepta"
SOURCE=ROOT/"src/linux_match_signed_v1.hepta"
COMPILER_SHA=parser.COMPILER_SHA
OPS=("match_int","match_octal","match_hex");BASE=dict(zip(OPS,(0,8,16)));EINVAL=(-22)&MASK;ERANGE=(-34)&MASK
assert __debug__

def cbuild(d):
    token.cbuild(d)
    raw=locked(parser.ORIGINAL,parser.ORIGINAL_SHA,parser.ORIGINAL_BLOB)
    string=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB)
    buflen=re.search(r"^#define NUMBER_BUF_LEN\s+[^\n]+",raw,re.M).group(0)
    defs=[extract(string,"memcpy")]
    # Put copy definition before its original match_number call.
    for name,typ in (("match_strlcpy","size_t "),("match_number","static int "),("match_int","int "),("match_octal","int "),("match_hex","int ")):
        at=raw.index(typ+name+"(");end=raw.index("\n}",at)+2;defs.append(raw[at:end])
    c=d/"original.c";c.write_text(c.read_text()+"\n#include <errno.h>\n"+buflen+"\n"
      +"".join("#define "+x+" original_"+x+"\n" for x in ("memcpy","match_strlcpy","match_int","match_octal","match_hex"))
      +"\n".join(defs)+"\n")
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        so=d/(f"wrapper{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(parser.BASE/"include"),"-I"+str(search.BASE/"include"),str(c),str(search.TABLE),"-o",str(so))
        lib=C.CDLL(str(so));refs.append({})
        for op in OPS:
            f=getattr(lib,"original_"+op);f.argtypes=[P,P];f.restype=C.c_int;refs[-1][op]=f
        us=lib.original_simple_strtoul;us.argtypes=[P,C.POINTER(P),C.c_uint];us.restype=C.c_ulong
        sg=lib.original_simple_strtol;sg.argtypes=[P,C.POINTER(P),C.c_uint];sg.restype=C.c_long
        refs[-1]["unsigned"]=us;refs[-1]["signed"]=sg
        reports.append({"opt":opt,"signed_char":signed,"sha256":sha(so.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,simple,d):
    sources={"signed":src,"simple":simple,"parser_basic":parser.SOURCE.read_bytes(),"copy":COPY.read_bytes(),
             "length":strlen_provider.LENGTH.read_bytes(),"hex":hexlib.DIGIT.read_bytes()}
    objs={};hashes={}
    for name,s in sources.items():
        raw=native(comp,s);p=d/(name+".o");p.write_bytes(raw);objs[name]=p;hashes[name]=sha(raw)
    old=json.loads((ROOT/"validation/native-linux-parser-v1-20261224/report-basic.json").read_text())
    assert hashes["parser_basic"]==old["build"]["caller_object_sha256"] and hashes["copy"]==old["build"]["provider_object_sha256"]
    prior=json.loads((ROOT/"validation/native-linux-parser-v1-20261224/report-match-token.json").read_text())
    assert [hashes["length"],hashes["hex"]]==prior["build"]["provider_object_sha256"]
    records={};targets={}
    for n,count in (("signed",6),("simple",4)):
        caller=objs[n];ap=d/(n+".abi");run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/(n+"-readback.o")))
        records[n]=abi_records(ap.read_bytes(),count)
        rel=run("readelf","-Wr",str(caller)).decode();targets[n]=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
        assert len(re.findall(r"\bR_X86_64_\w+",rel))==len(targets[n])
    assert records["signed"]==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[6,7,7],"result":1,"effects":14} for op in OPS]+[
        {"kind":1,"name":"native_linux_match_strlcpy_v1","parameters":[7,6],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_simple_number_value_v1","parameters":[6,1,1,7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_memcpy_v1","parameters":[7,6,1],"result":1,"effects":14}]
    assert records["simple"]==[
        {"kind":2,"name":"native_linux_simple_number_end_v1","parameters":[6,1,1],"result":1,"effects":10},
        {"kind":2,"name":"native_linux_simple_number_value_v1","parameters":[6,1,1,7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_strlen_v1","parameters":[6],"result":1,"effects":10},
        {"kind":1,"name":"native_linux_hex_to_bin_v1","parameters":[1],"result":1,"effects":8}]
    assert targets["signed"]==["native_linux_match_strlcpy_v1","native_linux_simple_number_value_v1","native_linux_memcpy_v1"]
    assert targets["simple"]==["native_linux_strlen_v1","native_linux_hex_to_bin_v1","native_linux_hex_to_bin_v1"]
    for omitted in list(objs)[1:]:
        r=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for n,p in objs.items() if n!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,list(objs.values()),"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,P,U,P,U];f.restype=U;fns[op]=f
    fns["simple_end"]=lib.native_linux_simple_number_end_v1;fns["simple_end"].argtypes=[P,U,U,U];fns["simple_end"].restype=U
    fns["simple_value"]=lib.native_linux_simple_number_value_v1;fns["simple_value"].argtypes=[P,U,U,U,P,U];fns["simple_value"].restype=U
    return fns,{"object_sha256":hashes,"abi":records,"actual_import_relocations":targets,"missing_providers_refused":5,
                "linked_relocations":0,"linked_sha256":sha(so.read_bytes())}

def simple_model(text,start,base,signed):
    text=text.split(b"\0",1)[0];data=text[start:];at=start;negative=signed and data.startswith(b"-")
    if negative:data=data[1:];at+=1
    if not base:
        if re.match(rb"0[xX][0-9a-fA-F]",data):base=16
        elif data.startswith(b"0"):base=8
        else:base=10
    if base==16 and data[:2].lower()==b"0x":data=data[2:];at+=2
    allowed=b"0123456789abcdef"[:base]
    n=0
    while n<len(data) and bytes([data[n]]).lower() in allowed:n+=1
    value=min(int(data[:n],base),MASK) if n and base>=2 else 0
    value=(-value)&MASK if negative else value
    return at+n,value

def model(op,data,old,workspace):
    if len(workspace)!=32:return INVALID,old,workspace
    prefix=data[:23]+b"\0";ws=prefix+workspace[len(prefix):]
    if len(data)>=24:return ERANGE,old,ws
    end,value=simple_model(data,0,BASE[op],True);ws=ws[:24]+value.to_bytes(8,"little")
    signed=value if value<1<<63 else value-(1<<64)
    if end==0:return EINVAL,old,ws
    if signed<-(1<<31) or signed>(1<<31)-1:return ERANGE,old,ws
    if len(old)<4:return INVALID,old,ws
    binary=(value&0xffffffff).to_bytes(4,"little")
    return 0,binary+old[4:],ws

def check_simple(fns,refs,data,start,base,signed,end,pad):
    sg=Guard(data,end,pad);dg=WriteGuard(b"\x91"*12,not end,pad)
    try:
        off,value=simple_model(data,start,base,signed);cfg=base|((1<<32) if signed else 0)
        assert fns["simple_end"](sg.pointer,len(data),start,cfg)==off
        actual=fns["simple_value"](sg.pointer,len(data),start,cfg,dg.pointer,12)
        assert actual==off,(data,start,base,signed,actual,off);dg.check(value.to_bytes(8,"little")+b"\x91"*4)
        for r in refs:
            ep=P();rc=r["signed" if signed else "unsigned"](sg.pointer+start,C.byref(ep),base)&MASK
            assert (ep.value-sg.pointer,rc)==(off,value),(data,start,base,signed,ep.value-sg.pointer,rc,off,value)
        return off,value
    finally:sg.close();dg.close()

def check_signed(fns,refs,op,data,old,workspace,end,pad):
    sg=Guard(data,end,pad);dg=WriteGuard(old,not end,pad);wg=WriteGuard(workspace,end,pad)
    try:
        sub=unsigned.Substring(sg.pointer,sg.pointer+len(data))
        rc,want,ww=model(op,data,old,workspace);assert rc!=INVALID
        got=fns[op](sg.pointer,len(data),dg.pointer,len(old),wg.pointer,32)
        assert got==rc,(op,data[:32],got,rc);dg.check(want);wg.check(ww)
        for gs in refs:
            rd=WriteGuard(old,not end,pad)
            try:
                got=gs[op](C.byref(sub),rd.pointer)&MASK
                assert got==rc;rd.check(want)
            finally:rd.close()
        return rc,want,ww
    finally:sg.close();dg.close();wg.close()

def simple_corpus():
    seed=(b"",b"-",b"+",b"+1",b"-0",b"-0x",b"0",b"0x",b"0xF",b"0xx",b"08",b"09",b"001",
          b"123foo",b"-123foo",b"18446744073709551615",b"18446744073709551616",b"-18446744073709551616",
          b"9223372036854775808",b"-9223372036854775808",b"0xffffffffffffffff",b"0x10000000000000000",
          b"01777777777777777777777",b"02000000000000000000000",b"\xff",b"\x80abc",b"12\0tail")
    for raw in seed:
        for base in range(17):
            for signed in (False,True):
                for start in {0,min(1,len(raw.split(b"\0",1)[0])),len(raw.split(b"\0",1)[0])}:
                    yield raw+b"\0",start,base,signed,True,0
    for pos in range(22):
        base_text=b"18446744073709551616abc"
        for x in range(256):
            data=base_text[:pos]+bytes([x])+base_text[pos+1:]+b"\0"
            yield data,0,10,bool(x&1),True,0
    rng=random.Random(24122536)
    for i in range(3000):
        raw=rng.choice(seed) if i%2 else rng.randbytes(i%65)
        text=raw+b"\0";l=text.index(0);start=rng.randrange(l+1)
        yield text,start,i%17,bool(i&1),bool(i&2),i%8
    for n in (127,128,129,4095):
        for base in (0,2,8,10,16):
            yield b"1"*n+b"\0",0,base,True,True,0

def signed_corpus():
    seed=(b"",b"-",b"+",b"-0",b"+0",b"08",b"09",b"0x",b"-0x",b"0xF",b"123foo",b" 12",b"12\n",b"2147483647",
         b"2147483648",b"-2147483648",b"-2147483649",b"18446744073709551615",b"18446744073709551616",b"-18446744073709551616",
         b"0xffffffffffffffff",b"0x10000000000000000",b"9223372036854775808",b"1\0trash",b"\xff")
    for raw in seed:
        for op in OPS:
            for suffix in (b"",b"\0",b"x",b"9"*24):
                yield op,raw+suffix,b"\x91"*8,b"\x83"*32,True,0
    rng=random.Random(24122537)
    for i in range(4000):
        v=rng.getrandbits(i%70)
        raw=rng.choice((str(v).encode(),hex(v).encode(),b"0"+oct(v)[2:].encode(),rng.randbytes(i%26)))
        raw=rng.choice((b"-",b"+",b""))+raw+rng.choice((b"",b"xyz",b"\n",b"\0tail"))
        for op in OPS:yield op,raw,b"\x91"*(4+i%9),rng.randbytes(32),bool(i&1),i%8
    for n in (23,24,25,4096,65537):
        for op in OPS:yield op,b"0"*n,b"\x91"*8,b"\x83"*32,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes();simple=SIMPLE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,simple,d);refs,creports,csha=cbuild(d)
        simple_count=0;simple_stream=hashlib.sha256()
        for row in simple_corpus():
            end,value=check_simple(fns,refs,*row);simple_count+=1;simple_stream.update(struct.pack("<QQ",end,value))
        counts={op:0 for op in OPS};codes={"0":0,"EINVAL":0,"ERANGE":0};stream=hashlib.sha256()
        for row in signed_corpus():
            rc,want,ww=check_signed(fns,refs,*row);counts[row[0]]+=1;codes["0" if rc==0 else "EINVAL" if rc==EINVAL else "ERANGE"]+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+ww)
        dead=Guard(b"",True)
        for op in OPS:
            for data in (b"+1",b"0"*24):
                g=Guard(data,True);wg=WriteGuard(b"\x83"*32,True)
                try:
                    sub=unsigned.Substring(g.pointer,g.pointer+len(data));rc,_,ww=model(op,data,b"",wg.data)
                    assert rc in (EINVAL,ERANGE)
                    assert fns[op](g.pointer,len(data),dead.base,0,wg.pointer,32)==rc;wg.check(ww)
                    assert all((r[op](C.byref(sub),dead.base)&MASK)==rc for r in refs)
                finally:g.close();wg.close()
        dead.close()
        invalid=0
        for data,start,base,old in ((b"abc",0,10,b"\x91"*8),(b"abc\0",4,10,b"\x91"*8),(b"abc\0",0,17,b"\x91"*8),(b"1\0",0,10,b"\x91"*7)):
            sg=Guard(data,True);dg=WriteGuard(old,True)
            try:
                assert fns["simple_value"](sg.pointer,len(data),start,base,dg.pointer,len(old))==INVALID;dg.check(old);invalid+=1
            finally:sg.close();dg.close()
        for op in OPS:
            for old,ws in ((b"\x91"*3,b"\x83"*32),(b"\x91"*4,b"\x83"*31)):
                sg=Guard(b"1",True);dg=WriteGuard(old,True);wg=WriteGuard(ws,True)
                try:
                    rc,want,ww=model(op,sg.data,old,ws);assert rc==INVALID
                    assert fns[op](sg.pointer,1,dg.pointer,len(old),wg.pointer,len(ws))==INVALID;dg.check(want);wg.check(ww);invalid+=1
                finally:sg.close();dg.close();wg.close()
        needle=b'a_max:u64 = const() {"value":18446744073709551615}';assert simple.count(needle)==1
        md=d/"wrong-saturation";md.mkdir();mf,mb=hbuild(comp,src,simple.replace(needle,b'a_max:u64 = const() {"value":18446744073709551614}'),md)
        assert [n for n in build["object_sha256"] if build["object_sha256"][n]!=mb["object_sha256"][n]]==["simple"]
        g=Guard(b"18446744073709551616",True);dg=WriteGuard(b"\x91"*4,True);wg=WriteGuard(b"\x83"*32,True)
        try:
            assert mf["match_int"](g.pointer,len(g.data),dg.pointer,4,wg.pointer,32)==0
            dg.check(b"\xfe\xff\xff\xff");wg.check(g.data+b"\0"+b"\x83"*3+b"\xfe"+b"\xff"*7)
            assert model("match_int",g.data,dg.data,b"\x83"*32)[1]==b"\xff"*4
        finally:g.close();dg.close();wg.close()
        wrapper_count=sum(counts.values());total=simple_count+wrapper_count
        report={"status":"PASS","scope":"ordinary permissive LP64 numeric text scanner and signed substring parser wrappers","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"simple_source_sha256":sha(simple),"compiler_sha256":COMPILER_SHA,
                "original_sha256":parser.ORIGINAL_SHA,"header_sha256":parser.HEADER_SHA,"original_c_sha256":csha,
                "original_references":creports,"build":build,"simple_text_rows":simple_count,"simple_native_calls":2*simple_count,
                "wrapper_valid_rows_by_export":counts,"wrapper_return_counts":codes,"valid_rows":total,
                "native_calls":2*simple_count+wrapper_count,"original_c_comparisons":total*len(refs),
                "original_no_result_access_controls":6,"malformed_unchanged_result_rows":invalid,
                "compiled_wrong_shared_saturation_rejected":True,"wrong_simple_object_sha256":mb["object_sha256"]["simple"],
                "simple_result_stream_sha256":simple_stream.hexdigest(),"wrapper_result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"native_calls":2*simple_count+wrapper_count,"original_c_comparisons":total*len(refs),"codes":codes}))
if __name__=="__main__":main()
