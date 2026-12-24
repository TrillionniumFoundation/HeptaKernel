#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary integer-list/range values and explicit offsets only; no option application."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v1 import build_graph
from linux_sized_strscpy_native_v1 import locked
import linux_cmdline_values_native_v1 as values
import linux_match_signed_native_v1 as simple
import argparse,hashlib,json,re,random,struct,tempfile
from pathlib import Path
SOURCE=ROOT/"src/linux_get_options_values_v1.hepta";COMPILER_SHA=values.COMPILER_SHA
assert __debug__

def cbuild(d):
    values.cbuild(d)
    raw=locked(values.ORIGINAL,values.ORIGINAL_SHA,values.ORIGINAL_BLOB)
    overflow=locked(values.OVERFLOW,values.OVERFLOW_SHA,values.OVERFLOW_BLOB)
    macro=re.search(r"^#define check_sub_overflow\(.*?\n[^\n]+",overflow,re.M).group(0)
    defs=[]
    for name,typ in (("get_range","static int "),("get_options","char *")):
        at=raw.index(typ+name+"(");end=raw.index("\n}",at)+2;defs.append(raw[at:end])
    c=d/"original.c";c.write_text(c.read_text()+"\n"+macro+"\n#define get_options original_get_options\n"+"\n".join(defs))
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        p=d/(f"opts{len(refs)}.so")
        run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(values.token.parser.BASE/"include"),"-I"+str(values.token.search.BASE/"include"),str(c),str(values.token.search.TABLE),"-o",str(p))
        lib=C.CDLL(str(p));f=lib.original_get_options;f.argtypes=[P,C.c_int,P];f.restype=P
        refs.append(f);reports.append({"opt":opt,"signed_char":signed,"sha256":sha(p.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    old=json.loads((ROOT/"validation/native-linux-cmdline-values-v1-20261224/report.json").read_text())
    rows=[]
    for m in old["build"]["modules"]:
        path=ROOT/"src"/(m["module"]+".hepta")
        rows.append({"module":m["module"],"source":path.read_bytes(),"source_sha256":m["source_sha256"],"object_sha256":m["object_sha256"]})
    rows.append({"module":"linux_get_options_values_v1","source":src,"source_sha256":sha(src),"object_sha256":sha(native(comp,src))})
    fns,build=build_graph(comp,rows,d,15,9)
    return fns["native_linux_get_options_v1"],build

def pack(data,n):return (n&MASK).to_bytes(8,"little")+data
def signed32(x):
    x&=0xffffffff
    return x if x<1<<31 else x-(1<<32)
def model(data,n,old,scratch):
    n=signed32(n);validate=n==0
    if len(data)>4096 or n>16384 or len(old)<4*max(n,1) or len(scratch)!=8:return INVALID,old,scratch
    out=bytearray(old);ws=scratch;i=1;at=0
    if (n>1 or validate) and data and b"\0" not in data:return INVALID,old,scratch
    while i<n or validate:
        slot=0 if validate else i
        rc,value,ws=values.model_get(data[at:],bytes(out[slot*4:slot*4+4]),ws);assert rc!=INVALID
        out[slot*4:slot*4+4]=value;at+=rc>>2;state=rc&3
        if state==0:break
        if state==3:
            at+=1;_,val=simple.simple_model(data,at,0,True);ws=val.to_bytes(8,"little")
            lower=signed32(int.from_bytes(out[slot*4:slot*4+4],"little"));upper=signed32(val)
            if upper<lower:break
            dist=min(upper-lower,2147483647);room=0 if validate else n-i
            for j in range(min(dist,room)):
                out[(slot+j)*4:(slot+j+1)*4]=((lower+j)&0xffffffff).to_bytes(4,"little")
            if not validate and dist>room:i=n;break
            if dist>=2147483647-i:break
            i+=dist-1
        i+=1
        if state==1:break
    out[0:4]=(i-1).to_bytes(4,"little")
    return at,bytes(out),ws

def check(fn,refs,data,n,old,scratch,end,pad):
    cfg=Guard(pack(data,n),end,pad);sg=Guard(data,not end,pad);dg=WriteGuard(old,end,pad);wg=WriteGuard(scratch,not end,pad)
    try:
        off,want,ww=model(data,n,old,scratch);assert off!=INVALID
        got=fn(cfg.pointer,len(cfg.data),dg.pointer,len(old),wg.pointer,8)
        assert got==off,(data[:64],n,got,off);dg.check(want);wg.check(ww)
        for ref in refs:
            rd=WriteGuard(old,end,pad)
            try:
                actual=ref(sg.pointer if data else None,signed32(n),rd.pointer)
                assert (actual-sg.pointer if data else 0)==off,(data[:64],n,actual,off)
                rd.check(want)
            finally:rd.close()
        return off,want,ww
    finally:cfg.close();sg.close();dg.close();wg.close()

def corpus():
    seed=(b"",b"0",b"1",b"-1",b"-",b"+1",b"1,2",b"1,,2",b"1,",b",1",b"1-3",b"3-1",b"3-3",b"1-3,5",b"1-3-5",
       b"-3--1",b"-1-3",b"1--3",b"0x1-0x3",b"08-09",b"0x-0x3",b"1-",b"0-",b"-1-",b"1-x",b"1-+4",
       b"2147483647-2147483647",b"1-2147483647",b"-2147483648-2147483647",b"2147483647--2147483648",
       b"0-2147483647",b"-1-2147483647",b"0-2147483646,9",b"18446744073709551616-4",
       b"-18446744073709551616-4",b"1\0tail",b"\xff",b"-\xff",b"1\n")
    ns=(-2147483648,-1,0,1,2,3,4,5,7,16,128,16384,0x100000000,0x100000003)
    for raw in seed:
        for n in ns:
            size=max(signed32(n),1)*4+8
            yield raw+b"\0",n,b"\x91"*size,b"\x83"*8,True,0
    for data in (b"",b"x",b"\0tail"):
        for n in (-1,1):yield data,n,b"\x91"*4,b"\x83"*8,True,0
    for x in range(256):
        for pos in range(6):
            raw=b"1-3,8";raw=raw[:pos]+bytes([x])+raw[pos+1:]
            for n in (0,2,5):
                yield raw+b"\0",n,b"\x91"*(max(n,1)*4+4),b"\x83"*8,True,0
    rng=random.Random(24122543)
    for i in range(6000):
        vals=[str(rng.randrange(-5,20)).encode() for _ in range(i%8+1)]
        raw=vals[0]
        for v in vals[1:]:raw+=rng.choice((b",",b"-",b",,",b"x"))+v
        if i%3==0:raw=rng.randbytes(i%29)
        n=rng.choice((0,1,2,3,4,8,12,32,64,128))
        yield raw+b"\0",n,b"\x91"*(max(n,1)*4+4),rng.randbytes(8),bool(i&1),4*(i%2)
    for n in (0,2,3,8,16384):
        yield b"1-16384\0",n,b"\x91"*(max(n,1)*4),b"\x83"*8,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fn,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        count=validate_count=0;stream=hashlib.sha256()
        for row in corpus():
            off,want,ww=check(fn,refs,*row);count+=1;validate_count+=int(signed32(row[1])==0)
            stream.update(struct.pack("<QQ",off,len(want)));stream.update(want+ww)
        invalid=0
        for cfgdata,old,ws in ((b"\0"*7,b"\x91"*4,b"\x83"*8),(pack(b"1\0",16385),b"\x91"*4,b"\x83"*8),
                              (pack(b"1\0",2),b"\x91"*7,b"\x83"*8),(pack(b"1\0",2),b"\x91"*8,b"\x83"*7),
                              (pack(b"1",3),b"\x91"*12,b"\x83"*8),(pack(b"0"*4096+b"\0",0),b"\x91"*4,b"\x83"*8)):
            cfg=Guard(cfgdata,True);dg=WriteGuard(old,True);wg=WriteGuard(ws,True)
            try:assert fn(cfg.pointer,len(cfgdata),dg.pointer,len(old),wg.pointer,len(ws))==INVALID;dg.check(old);wg.check(ws);invalid+=1
            finally:cfg.close();dg.close();wg.close()
        needle=b'e_nextval:u64 = int.add.wrap(e_value,e_one)';assert src.count(needle)==1
        md=d/"wrong-range";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'e_nextval:u64 = int.add.wrap(e_value,e_4)'),md)
        expected={r["module"]:r["object_sha256"] for r in build["modules"]};changed={r["module"]:r["object_sha256"] for r in mb["modules"]}
        assert [n for n in expected if expected[n]!=changed[n]]==["linux_get_options_values_v1"]
        cfg=Guard(pack(b"1-3\0",4),True);dg=WriteGuard(b"\x91"*16,True);wg=WriteGuard(b"\x83"*8,True)
        try:
            assert mf(cfg.pointer,len(cfg.data),dg.pointer,16,wg.pointer,8)==3
            dg.check(struct.pack("<4i",3,1,5,3));wg.check((3).to_bytes(8,"little"))
            assert model(b"1-3\0",4,dg.data,b"\x83"*8)[1]==struct.pack("<4i",3,1,2,3)
        finally:cfg.close();dg.close();wg.close()
        report={"status":"PASS","scope":"ordinary captured integer list/range values and explicit offsets only; no option application","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":values.ORIGINAL_SHA,"overflow_header_sha256":values.OVERFLOW_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows":count,"original_c_comparisons":count*len(refs),"validate_mode_rows":validate_count,"malformed_unchanged_rows":invalid,
                "compiled_wrong_range_step_rejected":True,"wrong_caller_object_sha256":changed["linux_get_options_values_v1"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":count,"original_c_comparisons":count*len(refs),"validate_rows":validate_count}))
if __name__=="__main__":main()
