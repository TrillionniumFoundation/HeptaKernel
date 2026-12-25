#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ordinary UTF8/UTF16 stream conversion using actual shared scalar helpers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_utf_scalar_native_v1 as scalar
import linux_unaligned_fixed_native_v1 as unaligned
import argparse,json,hashlib,struct,tempfile,random,re
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_nls_utf_stream_v1.hepta";EINVAL=(-22)&MASK
OPS=("utf8s_to_utf16s","utf16s_to_utf8s")
def cbuild(d):
    raw=locked(scalar.BASE/"fs/nls/nls_base.c",*scalar.LOCK["fs/nls/nls_base.c"]);head=locked(scalar.BASE/"include/linux/nls.h",*scalar.LOCK["include/linux/nls.h"])
    body=raw[raw.index("struct utf8_table {"):raw.index("int __register_nls(")]
    typ=re.search(r"^typedef u32 unicode_t;",head,re.M).group();wtyp=re.search(r"^typedef u16 wchar_t;",head,re.M).group();endian=re.search(r"enum utf16_endian \{.*?\};",head,re.S).group()
    c=d/"original.c";c.write_text('''#include <stdint.h>
#include <errno.h>
_Static_assert(EINVAL==22 && EILSEQ==84 && EOVERFLOW==75,"x86 errno");
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define wchar_t linux_wchar_t
#define EXPORT_SYMBOL(x)
#define __cpu_to_le16(x) ((u16)(x))
#define __le16_to_cpu(x) ((u16)(x))
#define __cpu_to_be16(x) __builtin_bswap16((u16)(x))
#define __be16_to_cpu(x) __builtin_bswap16((u16)(x))
'''+typ+"\n"+wtyp+"\n"+endian+"\n"+body)
    refs=[];reports=[]
    for opt,ubsan in (("-O0",False),("-O2",False),("-O2",True)):
        so=d/f"ref{len(refs)}.so";flags=["-fsanitize=undefined","-fno-sanitize-recover=undefined"] if ubsan else []
        run("cc","-shared","-fPIC","-fwrapv",opt,*flags,str(c),"-o",str(so));lib=C.CDLL(str(so));funcs={}
        for op in OPS:
            f=getattr(lib,op);f.argtypes=[P,C.c_int,C.c_int,P,C.c_int];f.restype=C.c_int;funcs[op]=f
        refs.append(funcs);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(c.read_bytes())
def hbuild(comp,d,mutation=None):
    pin=json.loads((ROOT/"compatibility/native-linux-nls-utf-scalar-v1-linux-source-lock.json").read_text())["native_modules"]
    pins={r["module"]:r for r in pin};src=SRC.read_bytes()
    rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]
    for path in (scalar.SRC,unaligned.SRC):rows.append(dict(pins[path.stem],source=path.read_bytes()))
    f,r=build_graph(comp,rows,d,26,7,mutation)
    return {op:f["native_linux_"+op+"_v1"] for op in OPS},r
def signed(x):return C.c_int(x&0xffffffff).value
def endian_order(e):return "big" if signed(e)==2 else "little"
def model8(data,raw_n,raw_budget,e):
    n=signed(raw_n);budget=signed(raw_budget);at=0;reached=0;out=bytearray();order=endian_order(e)
    while at<n and len(out)//2<budget:
        if at>=len(data):return INVALID,b"",at+1
        reached=max(reached,at+1);x=data[at]
        if not x:break
        if x<128:code=x;at+=1
        else:
            rc,code,reach=scalar.decode_model(data[at:],n-at);reached=max(reached,at+reach)
            if rc==INVALID:return INVALID,b"",reached
            if rc>=1<<63:return EINVAL,bytes(out),reached
            at+=rc
        if code>=65536:
            if budget-len(out)//2<2:break
            u=code-65536;out.extend((0xd800+(u>>10)).to_bytes(2,order));out.extend((0xdc00+(u&1023)).to_bytes(2,order))
        else:out.extend(code.to_bytes(2,order))
    return len(out)//2,bytes(out),reached
def model16(data,raw_n,raw_budget,e):
    n=signed(raw_n);budget=signed(raw_budget);at=0;reached=0;out=bytearray();order=endian_order(e)
    def get(i):return int.from_bytes(data[2*i:2*i+2],order)
    while at<n and len(out)<budget:
        if 2*at+2>len(data):return INVALID,b"",2*at+2
        x=get(at);reached=max(reached,2*at+2)
        if not x:break
        at+=1
        if 0xdc00<=x<=0xdfff:continue
        if 0xd800<=x<=0xdbff:
            if at>=n:break
            if 2*at+2>len(data):return INVALID,b"",2*at+2
            y=get(at);reached=max(reached,2*at+2)
            if not 0xdc00<=y<=0xdfff:continue
            x=65536+((x-0xd800)<<10)+(y-0xdc00);at+=1
        chars=chr(x).encode("utf-8")
        if len(out)+len(chars)>budget:break
        out.extend(chars)
    return len(out),bytes(out),reached
def limits(n,b):return ((b&0xffffffff)<<32)|(n&0xffffffff)
def make16(vals,e):return b"".join(x.to_bytes(2,endian_order(e)) for x in vals)
def corpus():
    rng=random.Random(24122501)
    u8seeds=(b"",b"a",b"\0",b"a\0z",b"\xc0\x80",b"a\xc0\x80",b"\xed\xa0\x80",b"a\xed\xa0\x80",b"\xf0\x90\x80\x80",b"a\xf0\x90\x80\x80",b"\xf4\x8f\xbf\xbf",b"\xf4\x90\x80\x80",b"\xff\x80\x80\x80\x80\x80\x80",b"\xe2\x82",b"a\xe2\x82",b"\x80",b"\xc2\x80",b"\xe0\xa0\x80")
    u16seeds=([],[0],[1],[0x7f],[0x80],[0x7ff],[0x800],[0xffff],[0xd800],[0xdc00],[65,0xd800],[0xd800,0xdc00],[0xdbff,0xdfff],[0xd800,65],[65,0xdc00,66],[0xd800,0xd800,0xdc00],[0xd800,0],[0xdc00,0],[65,0,66],[0xdc00,0xd800,0xdc00,0])
    for endian in (0,1,2,3,0xffffffff):
        for data in u8seeds:
            for n in (-1,0,1,2,3,4,len(data)):
                for budget in (-1,0,1,2,3,4,8):
                    yield OPS[0],data,n,budget,endian
        for vals in u16seeds:
            data=make16(vals,endian)
            for n in (-1,0,1,2,3,len(vals)):
                for budget in (-1,0,1,2,3,4,8):
                    yield OPS[1],data,n,budget,endian
    for lead in range(256):
        for second in (0,0x41,0x7f,0x80,0x9f,0xbf,0xc0,0xff):
            data=bytes([65,lead,second])+b"\x80"*5+b"\0"
            for n,budget in ((len(data),1),(len(data),2),(3,4),(len(data),8)):yield OPS[0],data,n,budget,lead%3
    for i in range(4000):
        endian=i%4
        if i%2:
            data=rng.randbytes(rng.randrange(65))+b"\0"
            if i%3==0:data="".join(chr(rng.choice([65,0x7ff,0x800,0x10000,0x10ffff])) for _ in range(i%14)).encode()+b"\0"
            yield OPS[0],data,rng.randrange(len(data)+1),rng.randrange(35),endian
        else:
            vals=[rng.choice([0,65,0x7f,0x80,0x800,0xd800,0xdbff,0xdc00,0xdfff,0xffff,rng.randrange(65536)]) for _ in range(i%33)]+[0]
            yield OPS[1],make16(vals,endian),rng.randrange(len(vals)+1),rng.randrange(65),endian
    for e in (0,2):
        yield OPS[0],b"a"*65536,65536,32768,e
        yield OPS[1],make16([65]*32768,e),32768,32768,e
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    counts={op:0 for op in OPS};invalid_sequences=partial=zero=shortened=unaligned_rows=adapter=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd)
        def row(op,data,n,budget,endian,unaligned_model=False):
            nonlocal invalid_sequences,partial,zero,shortened,unaligned_rows
            model=model8 if op==OPS[0] else model16;rc,output,reached=model(data,n,budget,endian)
            if rc==INVALID:return
            data=data[:reached];g=Guard(data,True,1 if unaligned_model else 0);old=b"\x91"*min(65536,len(output)+2);b=WriteGuard(old,True,1 if unaligned_model and op==OPS[0] else 0)
            ptr=g.base if not reached else g.pointer;expected=output+old[len(output):]
            try:
                got=f[op](ptr,len(data),b.pointer,len(old),limits(n,budget),endian&MASK);assert got==rc,(op,data[:32],n,budget,endian,got,rc);b.check(expected)
                if not unaligned_model:
                    for r in refs:
                        z=WriteGuard(old,True)
                        try:orig=r[op](ptr,signed(n),signed(endian),z.pointer,signed(budget))&MASK;assert orig==rc;z.check(expected)
                        finally:z.close()
                    counts[op]+=1;invalid_sequences+=rc==EINVAL;partial+=rc==EINVAL and bool(output);zero+=not reached
                    shortened+=reached<max(0,signed(n))*(2 if op==OPS[1] else 1)
                else:unaligned_rows+=1
                stream.update(struct.pack("<Q",got)+expected)
            finally:g.close();b.close()
        for case in corpus():row(*case)
        row(OPS[0],b"\xf0\x90\x80\x80\0",5,4,2,True);row(OPS[1],make16([0xd800,0xdc00,0],2),3,8,2,True)
        # Adapter malformed second reached code unit / output after a
        # successful prefix must refuse without committing that prefix.
        for op,data,n,budget,endian,old in ((OPS[0],b"a\xe2\x82",4,8,0,b"x"*8),(OPS[0],b"ab",2,2,0,b"x"*2),(OPS[1],make16([65,0xd800],0),3,8,0,b"x"*8),(OPS[1],make16([65,0x800],0),2,4,0,b"x"*2)):
            g=Guard(data,True);b=WriteGuard(old,True)
            try:assert f[op](g.pointer,len(data),b.pointer,len(old),limits(n,budget),endian)==INVALID;b.check(old);adapter+=1
            finally:g.close();b.close()
        # Actual common scalar parser change causes stream invalid sequence
        # to be accepted while the stream caller and endian provider stay exact.
        source=scalar.SRC.read_bytes();needle=b'  surrogate:u64 = const() {"value":55296}';assert source.count(needle)==1
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,{scalar.SRC.stem:source.replace(needle,b'  surrogate:u64 = const() {"value":0}')})
        # Prefix chosen outside mutated zero-scalar group.
        g=Guard(b"\xed\xa0\x80",True);b=WriteGuard(b"\x91"*2,True)
        try:assert mf[OPS[0]](g.pointer,3,b.pointer,2,limits(3,1),0)==1;b.check(struct.pack("<H",0xd800));assert model8(g.data,3,1,0)[0]==EINVAL
        finally:g.close();b.close()
        good={r["module"]:r["object_sha256"] for r in hreport["modules"]};bad={r["module"]:r["object_sha256"] for r in mreport["modules"]};assert [n for n in good if good[n]!=bad[n]]==[scalar.SRC.stem]
        provider=unaligned.SRC.read_bytes();needle=b'l_ord:u64 = select(l_big,l_reverse,l_i)';assert provider.count(needle)==1
        md2=d/"wrong-endian";md2.mkdir();mf2,mreport2=hbuild(comp,md2,{unaligned.SRC.stem:provider.replace(needle,b'l_ord:u64 = select(l_big,l_i,l_reverse)')});g=Guard(make16([65],0),True);b=WriteGuard(b"\x91"*4,True)
        try:assert mf2[OPS[1]](g.pointer,2,b.pointer,4,limits(1,4),0)==3;b.check(chr(0x4100).encode()+b"\x91")
        finally:g.close();b.close()
        bad2={r["module"]:r["object_sha256"] for r in mreport2["modules"]};assert [n for n in good if good[n]!=bad2[n]]==[unaligned.SRC.stem]
    report={"status":"PASS","scope":"ordinary NLS caller UTF8/UTF16 stream profiles, no filesystem or NLS registration","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","compiler_sha256":COMPILER_SHA,"source_sha256":sha(SRC.read_bytes()),"valid_original_rows_by_export":counts,"original_c_comparisons":3*sum(counts.values()),"original_utf8_EINVAL_rows":invalid_sequences,"original_utf8_partial_written_error_rows":partial,"original_zero_input_access_rows":zero,"original_reached_short_prefix_rows":shortened,"native_unaligned_model_only_rows":unaligned_rows,"adapter_preflight_no_write_refusals":adapter,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_shared_scalar_negative":{"linked_sha256":mreport["linked_sha256"],"other_objects_unchanged":2},"compiled_wrong_shared_endian_negative":{"linked_sha256":mreport2["linked_sha256"],"other_objects_unchanged":2},"full_linux":"HOLD","production_symbols_replaced":0}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_original_rows_by_export","original_c_comparisons","original_utf8_EINVAL_rows","original_utf8_partial_written_error_rows","original_zero_input_access_rows","original_reached_short_prefix_rows")}))
if __name__=="__main__":main()
