#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary Linux 8/16-bit narrow wrappers using actual existing native strict parsing."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard,SOURCE as COPY
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_match_unsigned_native_v1 as unsigned
import linux_match_token_native_v1 as token
import linux_kstrtoull_v1_cases as ull_cases
import linux_kstrto32_v1_cases as int_cases
import argparse,hashlib,json,re,random,struct,subprocess,tempfile
from pathlib import Path
SOURCE=ROOT/"src/linux_kstrto_narrow_v1.hepta";COMPILER_SHA=token.COMPILER_SHA
S64_SOURCE=ROOT/"src/linux_kstrtoll_v1.hepta";S64_SHA="b0446946b982b4eeb04975e2a3ea5c2bd347157e1b075314232b725090a37259"
OPS=("kstrtou16","kstrtos16","kstrtou8","kstrtos8")
WIDTH=dict(zip(OPS,(2,2,1,1)));SIGNED={OPS[1],OPS[3]}
EINVAL=(-22)&MASK;ERANGE=(-34)&MASK
assert __debug__

def cbuild(d):
    unsigned.cbuild(d)
    ks=locked(token.KSTR,token.KSTR_SHA,token.KSTR_BLOB)
    defs=[]
    for n in ("kstrtoll",*OPS):
        at=ks.index("int "+n+"(");end=ks.index("\n}",at)+2;defs.append(ks[at:end])
    c=d/"original.c";c.write_text(c.read_text()+"\ntypedef uint8_t u8;typedef int8_t s8;typedef uint16_t u16;typedef int16_t s16;\n"
        +"".join("#define "+x+" original_"+x+"\n" for x in ("kstrtoll",*OPS))+"\n".join(defs))
    refs=[];reports=[]
    for opt,signed in (("-O0",True),("-O2",True),("-O2",False)):
        p=d/(f"narrow{len(refs)}.so");run("cc","-shared","-fPIC","-fno-builtin",opt,"-fsigned-char" if signed else "-funsigned-char",
            "-I"+str(d),"-I"+str(unsigned.parser.BASE/"include"),"-I"+str(unsigned.search.BASE/"include"),str(c),str(unsigned.search.TABLE),"-o",str(p))
        lib=C.CDLL(str(p));refs.append({})
        for op in OPS:
            f=getattr(lib,"original_"+op);f.argtypes=[P,C.c_uint,P];f.restype=C.c_int;refs[-1][op]=f
        reports.append({"opt":opt,"signed_char":signed,"sha256":sha(p.read_bytes())})
    return refs,reports,sha(c.read_bytes())

def hbuild(comp,src,d):
    sources={"narrow":src,"kstrtoull":unsigned.U64_SOURCE.read_bytes(),"kstrtoll":S64_SOURCE.read_bytes(),"copy":COPY.read_bytes()}
    assert sha(sources["kstrtoull"])==unsigned.U64_SHA and sha(sources["kstrtoll"])==S64_SHA
    objs={};hashes={}
    for n,s in sources.items():
        raw=native(comp,s);p=d/(n+".o");p.write_bytes(raw);objs[n]=p;hashes[n]=sha(raw)
    old=json.loads((ROOT/"validation/native-linux-parser-v1-20261224/report-match-unsigned.json").read_text())
    assert hashes["kstrtoull"]==old["build"]["object_sha256"]["kstrtoull"] and hashes["copy"]==old["build"]["object_sha256"]["copy"]
    caller=objs["narrow"];ap=d/"caller.abi";run("objcopy","--dump-section",".hia.abi="+str(ap),str(caller),str(d/"readback.o"))
    records=abi_records(ap.read_bytes(),7)
    assert records==[{"kind":2,"name":"native_linux_"+op+"_v1","parameters":[6,7,7],"result":1,"effects":14} for op in OPS]+[
        {"kind":1,"name":"native_linux_kstrtoull_v1","parameters":[6,1,7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_kstrtoll_v1","parameters":[6,1,7],"result":1,"effects":14},
        {"kind":1,"name":"native_linux_memcpy_v1","parameters":[7,6,1],"result":1,"effects":14}]
    rel=run("readelf","-Wr",str(caller)).decode();targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",rel)
    assert targets==["native_linux_memcpy_v1","native_linux_kstrtoll_v1","native_linux_kstrtoull_v1"]
    assert len(re.findall(r"\bR_X86_64_\w+",rel))==3
    for omitted in list(objs)[1:]:
        r=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for n,p in objs.items() if n!=omitted),"-o",str(d/"missing.so")],capture_output=True,timeout=20)
        assert r.returncode
    so=link(d,list(objs.values()),"linked.so");lib=C.CDLL(str(so));fns={}
    for op in OPS:
        f=getattr(lib,"native_linux_"+op+"_v1");f.argtypes=[P,U,P,U,P,U];f.restype=U;fns[op]=f
    return fns,{"object_sha256":hashes,"provider_source_sha256":{"kstrtoull":unsigned.U64_SHA,"kstrtoll":S64_SHA},"abi":records,
                "actual_import_relocations":targets,"missing_providers_refused":3,"linked_relocations":0,"linked_sha256":sha(so.read_bytes())}

def pack(data,base):return (base&MASK).to_bytes(8,"little")+data

def model(op,data,base,old,scratch):
    if len(scratch)!=8 or len(data)>4096:return INVALID,old,scratch
    base&=0xffffffff
    if not data or b"\0" not in data or base>16:return EINVAL,old,scratch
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
    if value>MASK:return ERANGE,old,scratch
    if not n or text[n:] not in (b"",b"\n"):return EINVAL,old,scratch
    if op in SIGNED:
        if value>(1<<63 if negative else (1<<63)-1):return ERANGE,old,scratch
        if negative:value=-value
    raw=(value&MASK).to_bytes(8,"little");w=WIDTH[op];bits=8*w
    if op in SIGNED:
        if not -(1<<(bits-1))<=value<(1<<(bits-1)):return ERANGE,old,raw
    elif value>=1<<bits:return ERANGE,old,raw
    if len(old)<w:return INVALID,old,raw
    return 0,raw[:w]+old[w:],raw

def check(fns,refs,op,data,base,old,scratch,end,pad):
    cfg=Guard(pack(data,base),end,pad);sg=Guard(data,not end,pad);dg=WriteGuard(old,end,pad);wg=WriteGuard(scratch,not end,pad)
    try:
        rc,want,ww=model(op,data,base,old,scratch);assert rc!=INVALID
        actual=fns[op](cfg.pointer,len(cfg.data),dg.pointer,len(old),wg.pointer,8)
        assert actual==rc,(op,data[:30],base,actual,rc);dg.check(want);wg.check(ww)
        for r in refs:
            rd=WriteGuard(old,end,pad)
            try:
                got=r[op](sg.pointer,base&0xffffffff,rd.pointer)&MASK
                assert got==rc;rd.check(want)
            finally:rd.close()
        return rc,want,ww
    finally:cfg.close();sg.close();dg.close();wg.close()

def corpus():
    seed=(b"",b"+",b"-",b"-0",b"+0",b"00",b"08",b"0x",b"0xff",b"0x100",b"123x",b"123\n",b"256",b"255",b"127",b"128",b"-128",b"-129",
          b"65535",b"65536",b"32767",b"32768",b"-32768",b"-32769",b"18446744073709551615",b"18446744073709551616x",
          b"-9223372036854775808",b"-9223372036854775809",b"9223372036854775808",b"1\0tail",b"\xff")
    for raw in seed:
        for base in range(17):
            for op in OPS:
                yield op,raw+b"\0",(1<<32)|base,b"\x91"*6,b"\x83"*8,True,0
    for i,c in enumerate(ull_cases.selected_cases()):
        if 1<=len(c.captured)<=4096 and b"\0" in c.captured and c.raw_base&0xffffffff<=16:
            for op in (OPS[0],OPS[2]):yield op,c.captured,c.raw_base,b"\x91"*(WIDTH[op]+i%5),b"\x83"*8,bool(i&1),i%8
    for i,c in enumerate(int_cases.selected_cases()):
        if c.entry=="native_linux_kstrtoint_v1" and 1<=len(c.captured)<=4096 and b"\0" in c.captured and c.raw_base&0xffffffff<=16:
            for op in (OPS[1],OPS[3]):yield op,c.captured,c.raw_base,b"\x91"*(WIDTH[op]+i%5),b"\x83"*8,bool(i&1),i%8
    for n in range(-260,261):
        for op in OPS:
            yield op,str(n).encode()+b"\0",10,b"\x91"*4,b"\x83"*8,True,0
    for n in (*range(32760,32776),*range(65528,65544),*range(-32776,-32760)):
        for op in OPS:
            for base in (0,8,10,16):
                raw=(b"-" if n<0 else b"")+ (str(abs(n)).encode() if base in (0,10) else ull_cases.encode(abs(n),base))
                yield op,raw+b"\0",base,b"\x91"*4,b"\x83"*8,True,0

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=hbuild(comp,src,d);refs,creports,csha=cbuild(d)
        counts={op:0 for op in OPS};codes={"0":0,"EINVAL":0,"ERANGE":0};stream=hashlib.sha256();narrow_range=0
        for row in corpus():
            rc,want,ww=check(fns,refs,*row);counts[row[0]]+=1;codes["0" if rc==0 else "EINVAL" if rc==EINVAL else "ERANGE"]+=1
            narrow_range+=int(rc==ERANGE and ww!=row[4])
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+ww)
        dead=Guard(b"",True)
        for op in OPS:
            for data in (b"x\0",b"18446744073709551616\0",b"65536\0"):
                cfg=Guard(pack(data,10),True);sg=Guard(data,True);wg=WriteGuard(b"\x83"*8,True)
                try:
                    rc,_,ww=model(op,data,10,b"",wg.data);assert rc in (EINVAL,ERANGE)
                    assert fns[op](cfg.pointer,len(cfg.data),dead.base,0,wg.pointer,8)==rc;wg.check(ww)
                    assert all((r[op](sg.pointer,10,dead.base)&MASK)==rc for r in refs)
                finally:cfg.close();sg.close();wg.close()
        dead.close()
        invalid=0
        for op in OPS:
            for cfg_bytes,old,work in ((b"\x00"*7,b"\x91"*WIDTH[op],b"\x83"*8),(pack(b"1\0",10),b"\x91"*WIDTH[op],b"\x83"*7),
                                      (pack(b"1\0",10),b"\x91"*(WIDTH[op]-1),b"\x83"*8)):
                cfg=Guard(cfg_bytes,True);dg=WriteGuard(old,True);wg=WriteGuard(work,True)
                try:
                    assert fns[op](cfg.pointer,len(cfg.data),dg.pointer,len(old),wg.pointer,len(work))==INVALID;dg.check(old)
                    wg.check((1).to_bytes(8,"little") if len(cfg_bytes)>=8 and len(work)==8 else work);invalid+=1
                finally:cfg.close();dg.close();wg.close()
        # Wrong narrow-only maximum (not the strict shared parsing
        # providers) rejects 255 which original kstrtou8 accepts.
        needle=b'max:u64 = const() {"value":255}';assert src.count(needle)==1
        md=d/"wrong-width";md.mkdir();mf,mb=hbuild(comp,src.replace(needle,b'max:u64 = const() {"value":254}'),md)
        assert [n for n in build["object_sha256"] if build["object_sha256"][n]!=mb["object_sha256"][n]]==["narrow"]
        cfg=Guard(pack(b"255\0",10),True);dg=WriteGuard(b"\x91",True);wg=WriteGuard(b"\x83"*8,True)
        try:
            assert mf[OPS[2]](cfg.pointer,len(cfg.data),dg.pointer,1,wg.pointer,8)==ERANGE;dg.check(dg.data);wg.check((255).to_bytes(8,"little"))
            assert model(OPS[2],b"255\0",10,dg.data,b"\x83"*8)[0]==0
        finally:cfg.close();dg.close();wg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary native Linux 8/16-bit integer conversion wrappers, strict 64-bit providers retained","full_linux_acceptance":"HOLD",
                "source_sha256":sha(src),"compiler_sha256":COMPILER_SHA,"original_sha256":token.KSTR_SHA,
                "original_c_sha256":csha,"original_references":creports,"build":build,
                "valid_rows_by_export":counts,"valid_rows":total,"original_c_comparisons":total*len(refs),"original_return_counts":codes,
                "narrow_range_rows_after_successful_64bit_parse":narrow_range,"original_no_result_access_controls":12,
                "malformed_unchanged_result_rows":invalid,"compiled_wrong_width_rejected":True,"wrong_width_object_sha256":mb["object_sha256"]["narrow"],
                "result_stream_sha256":stream.hexdigest()}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs),"codes":codes,"narrow_range":narrow_range}))
if __name__=="__main__":main()
