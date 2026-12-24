#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned ordinary unsigned decimal width renderer; actual cross-PR quotient."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
from linux_match_token_native_v1 import VSPRINTF,VSPRINTF_SHA,VSPRINTF_BLOB
import argparse,re,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_num_to_str_v1.hepta";PROVIDER=ROOT/"src/linux_div_u64_scalar_v1.hepta"
DIV=ROOT/"tests/linux_reference/num_to_str_locked/include/asm-generic/div64.h"
DIV_SHA="288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9";DIV_BLOB="25e7b4b58dcf55a395b9db72e01f2cd220da58a0"
MATH_SOURCE_SHA="726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3";MATH_OBJECT_SHA="a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b";MATH_BLOB="b7726b81864d67696159e8697beb1f95e26a1c63"
def cbuild(d):
    raw=locked(VSPRINTF,VSPRINTF_SHA,VSPRINTF_BLOB);div=locked(DIV,DIV_SHA,DIV_BLOB)
    a=raw.index("static const u16 decpair[100]");b=raw.index("#elif BITS_PER_LONG == 32",a);digits=raw[a:b]+"\n#endif\n"
    a=raw.index("int num_to_str(");body=raw[a:raw.index("\n}",a)+2]
    a=div.index("# define do_div(n,base)");macro=div[a:div.index("\n\n#elif",a)]
    p=d/"original.c";p.write_text('''#include <stdint.h>
#define BITS_PER_LONG 64
#define BITS_PER_LONG_LONG 64
#define __aligned(x) __attribute__((aligned(x)))
#define __force
#define cpu_to_le16(x) ((uint16_t)(x))
#define noinline_for_stack __attribute__((noinline))
typedef uint16_t u16;
typedef uint64_t u64;
'''+macro+"\n"+digits+"\n"+body)
    refs=[];reports=[]
    for opt,ubsan in (("-O0",False),("-O2",False),("-O2",True)):
        so=d/f"ref{len(refs)}.so";flags=["-fsanitize=undefined","-fno-sanitize-recover=undefined"] if ubsan else []
        run("cc","-shared","-fPIC","-fno-strict-aliasing",opt,*flags,str(p),"-o",str(so));lib=C.CDLL(str(so));f=lib.num_to_str;f.argtypes=[P,C.c_int,U,C.c_uint];f.restype=C.c_int
        refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();provider=PROVIDER.read_bytes()
    assert sha(provider)==MATH_SOURCE_SHA and hashlib.sha1(b"blob "+str(len(provider)).encode()+b"\0"+provider).hexdigest()==MATH_BLOB
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(module=PROVIDER.stem,source=provider,source_sha256=MATH_SOURCE_SHA,object_sha256=MATH_OBJECT_SHA)]
    needle=b'  d:u64 = int.cast(divisor) {"mode":"wrap"}';assert provider.count(needle)==2
    mutant=provider.replace(needle,b'  d:u64 = const() {"value":11}',1)
    f,r=build_graph(comp,rows,d,4,2,{PROVIDER.stem:mutant} if wrong else None);return f,r
def model(num,raw_size,raw_width):
    size=C.c_int(raw_size&0xffffffff).value;width=raw_width&0xffffffff;data=str(num).encode()
    if len(data)>size or width>size:return 0,b""
    data=b" "*max(0,width-len(data))+data;return len(data),data
def limits(size,width):return ((width&0xffffffff)<<32)|(size&0xffffffff)
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    rng=random.Random(24122504);count=overflow=negative=padding=invalid=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd);direct=f["native_linux_num_to_str_v1"];at=f["native_linux_num_to_str_at_v1"]
        def row(num,size,width,offset=0,padding_tail=2):
            nonlocal count,overflow,negative,padding
            rc,want=model(num,size,width);assert offset+len(want)<=65536
            old=b"\x91"*min(65536,offset+len(want)+padding_tail);expected=old[:offset]+want+old[offset+len(want):];a=WriteGuard(old[offset:],True);b=WriteGuard(old,True)
            try:
                da=a.pointer if rc else a.base;db=b.pointer if rc else b.base
                got=direct(da,len(a.data),num,size&MASK,width&MASK);assert got==rc,(num,size,width,got,rc);a.check(expected[offset:])
                gotat=at(db,len(old),offset,num,limits(size,width));assert gotat==rc;b.check(expected)
                for r in refs:
                    z=WriteGuard(old,True)
                    try:assert r(z.pointer+offset if rc else z.base,C.c_int(size&0xffffffff).value,num,width&0xffffffff)==rc;z.check(expected)
                    finally:z.close()
                count+=1;overflow+=not rc;negative+=C.c_int(size&0xffffffff).value<0;padding+=rc and len(str(num))<rc
                stream.update(struct.pack("<Q",got)+expected)
            finally:a.close();b.close()
        for x in range(10001):row(x,32,x%25,x%7)
        vals={0,1,9,10,11,MASK,MASK-1,1<<63,(1<<63)-1}
        for e in range(20):
            p10=10**e
            for x in (p10-1,p10,p10+1):vals.add(x)
        for num in sorted(vals):
            n=len(str(num))
            for width in (0,1,max(0,n-1),n,n+1,32,65536,0xffffffff,0x100000000):
                for size in (-1,0,1,max(0,n-1),n,n+1,32,65536,0x7fffffff,0x80000000,0x100000020):
                    # Huge successful width must fit the selected cap;
                    # other large size/width combinations are refusals.
                    rc,_=model(num,size,width)
                    if rc<=65536:row(num,size,width,0 if rc>=65530 else 3)
        for i in range(5000):
            num=rng.getrandbits(64);size=rng.choice([rng.randrange(65),-1,0x100000000+rng.randrange(65)]);width=rng.randrange(65)
            row(num,size,width,i%8)
        # Both exact reused math exports are actually present and exercised,
        # but these observations are not counted as newly implemented math.
        for num in (0,1,9,10,MASK):
            assert f["native_linux_div_u64_scalar_v1"](num,10)==num//10
            assert f["native_linux_div_u64_remainder_scalar_v1"](num,10)==num%10
        b=WriteGuard(b"\x91"*4,True);dead=Guard(b"",True)
        try:
            assert direct(b.pointer,4,12345,5,0)==INVALID;b.check(b.data);invalid+=1
            assert at(b.pointer,4,2,1234,limits(4,0))==INVALID;b.check(b.data);invalid+=1
            assert at(b.pointer,4,MASK,1,limits(1,0))==INVALID;b.check(b.data);invalid+=1
            assert at(dead.base,0,0,0,limits(0,0))==0
            assert direct(dead.base,65537,1,1,0)==INVALID;invalid+=1
        finally:b.close();dead.close()
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,True);b=WriteGuard(b"\x91"*8,True)
        try:
            rc=mf["native_linux_num_to_str_v1"](b.pointer,8,123,8,0);actual=C.string_at(b.pointer,8);b.check(actual)
            assert (rc,actual)!=(3,b"123"+b"\x91"*5)
        finally:b.close()
        assert hreport["modules"][0]["object_sha256"]==mreport["modules"][0]["object_sha256"]
    report={"status":"PASS","scope":"ordinary caller-owned supplied unsigned decimal value rendering, no proc/file/kernel state or output","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{"lib/vsprintf.c":{"sha256":VSPRINTF_SHA,"git_blob":VSPRINTF_BLOB},"include/asm-generic/div64.h":{"sha256":DIV_SHA,"git_blob":DIV_BLOB}},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(SRC.read_bytes()),"valid_rows":count,"native_renderer_calls":2*count,"original_c_comparisons":3*count,"original_overflow_noaccess_rows":overflow,"original_negative_size_rows":negative,"original_padded_rows":padding,"adapter_no_write_refusals":invalid,"external_div_provider_boundary_calls":10,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_shared_quotient":{"linked_sha256":mreport["linked_sha256"],"caller_object_unchanged":True},"full_linux":"HOLD","production_symbols_replaced":0}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows","native_renderer_calls","original_c_comparisons","original_overflow_noaccess_rows","original_padded_rows")}))
if __name__=="__main__":main()
