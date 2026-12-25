#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original ordinary NLS scalar UTF8/UTF32 conversion and precedence."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_unaligned_fixed_native_v1 as unaligned
import argparse,hashlib,json,random,struct,tempfile,re
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_nls_utf_scalar_v1.hepta";BASE=ROOT/"tests/linux_reference/nls_scalar_locked"
LOCK={"fs/nls/nls_base.c":("a121f305e92b6915e817c85de3c87eddea42d0a8507a29d84b157e53f970b796","a5c3a9f1b8dc5937eb366820ea50a6c8114e885d"),"include/linux/nls.h":("4b2d38eced38722fbc52eedbe177af65aeb39adab5d271fe8c732b76fe65b980","e0bf8367b274a3d754f77e6864fc87ba274b838e")}
EILSEQ=(-84)&MASK;EOVERFLOW=(-75)&MASK
def cbuild(d):
    raw=locked(BASE/"fs/nls/nls_base.c",*LOCK["fs/nls/nls_base.c"]);head=locked(BASE/"include/linux/nls.h",*LOCK["include/linux/nls.h"])
    body=raw[raw.index("struct utf8_table {"):raw.index("static inline void put_utf16(")]
    typ=re.search(r"^typedef u32 unicode_t;",head,re.M).group()
    c=d/"original.c";c.write_text("#include <stdint.h>\n#include <errno.h>\n_Static_assert(EILSEQ==84 && EOVERFLOW==75,\"x86 errno\");\ntypedef uint8_t u8; typedef uint32_t u32;\n#define EXPORT_SYMBOL(x)\n"+typ+"\n"+body)
    refs=[];reports=[]
    for opt,ubsan in (("-O0",False),("-O2",False),("-O2",True)):
        so=d/(f"ref{len(refs)}.so");flags=["-fsanitize=undefined","-fno-sanitize-recover=undefined"] if ubsan else []
        run("cc","-shared","-fPIC","-fwrapv",opt,*flags,str(c),"-o",str(so));lib=C.CDLL(str(so))
        dec=lib.utf8_to_utf32;dec.argtypes=[P,C.c_int,P];dec.restype=C.c_int
        enc=lib.utf32_to_utf8;enc.argtypes=[C.c_uint32,P,C.c_int];enc.restype=C.c_int
        refs.append((dec,enc));reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(c.read_bytes())
def hbuild(comp,d,mutation=None):
    pin=json.loads((ROOT/"compatibility/native-linux-unaligned-fixed-v1-linux-source-lock.json").read_text())["native_modules"][0]
    source=SRC.read_bytes();provider=unaligned.SRC.read_bytes()
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(pin,source=provider)]
    f,r=build_graph(comp,rows,d,24,1,mutation)
    return {op:f["native_linux_"+op+"_v1"] for op in ("utf8_to_utf32","utf32_to_utf8","utf8_decode_token","utf32_to_utf8_at")},r
def decode_model(data,raw_len):
    if not data:return INVALID,0,0
    n=C.c_int(raw_len&0xffffffff).value;x=data[0]
    if x<0x80:return 1,x,1
    need=2 if 0xc0<=x<=0xdf else 3 if 0xe0<=x<=0xef else 4 if 0xf0<=x<=0xf7 else 5 if 0xf8<=x<=0xfb else 6 if 0xfc<=x<=0xfd else 7
    for i in range(1,need):
        if n<=i:return EOVERFLOW,0,i
        if len(data)<=i:return INVALID,0,i+1
        if not 0x80<=data[i]<=0xbf:return EILSEQ,0,i+1
    if need>4:return EILSEQ,0,need
    try:u=ord(data[:need].decode("utf-8","strict"))
    except UnicodeDecodeError:return EILSEQ,0,need
    return need,u,need
def encode_model(code,raw_max,null):
    if null:return 0,b""
    x=code&0xffffffff
    if x>0x10ffff or 0xd800<=x<=0xdfff:return EILSEQ,b""
    data=chr(x).encode("utf-8");maxout=C.c_int(raw_max&0xffffffff).value
    if 0<=maxout<len(data):return EOVERFLOW,b""
    return len(data),data
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);args=p.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    rng=random.Random(24122500);counts={"decode":0,"encode":0,"decode_EILSEQ":0,"decode_EOVERFLOW":0,"encode_EILSEQ":0,"encode_EOVERFLOW":0,"decode_nonpositive_ASCII":0,"encode_null":0,"encode_negative_budget_success":0,"guard_reached_prefix_rows":0};stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=cbuild(cd);f,hreport=hbuild(comp,gd)
        def decrow(data,raw_n,prefix=b"",exact=True):
            rc,code,reached=decode_model(data,raw_n);assert rc!=INVALID
            if exact:data=data[:reached]
            g=Guard(prefix+data,True);old=b"\x91"*8;b=WriteGuard(old,True)
            try:
                got=f["utf8_to_utf32"](g.pointer+len(prefix),len(data),raw_n&MASK,b.pointer,8);assert got==rc,(data,raw_n,got,rc)
                token=f["utf8_decode_token"](g.pointer,len(g.data),len(prefix),raw_n&MASK)
                assert token==(rc<<32|code if rc<1<<63 else rc),(data,raw_n,token,rc,code)
                expected=(code.to_bytes(4,"little")+old[4:]) if rc<1<<63 else old;b.check(expected)
                for original,_ in refs:
                    dst=C.c_uint32(0x91919191);ret=original(g.pointer+len(prefix),C.c_int(raw_n&0xffffffff).value,C.byref(dst))&MASK;assert ret==rc and dst.value==(code if rc<1<<63 else 0x91919191),(data,raw_n,ret,rc,dst.value,code)
                counts["decode"]+=1;counts["decode_EILSEQ"]+=rc==EILSEQ;counts["decode_EOVERFLOW"]+=rc==EOVERFLOW
                counts["decode_nonpositive_ASCII"]+=rc==1 and C.c_int(raw_n&0xffffffff).value<=0;counts["guard_reached_prefix_rows"]+=exact
                stream.update(struct.pack("<QQ",got,token)+expected)
            finally:g.close();b.close()
        # All 65536 lead/second-byte combinations, and the precise
        # continuation/budget precedence for all lead bytes.
        for lead in range(256):
            for second in range(256):decrow(bytes([lead,second])+b"\x80"*5,2,b"!")
            for n in (-2147483648,-1,0,1,2,3,4,5,6,7,8,0x100000000):
                for badpos in range(1,7):
                    data=bytearray([lead]+[0x80]*6);data[badpos]=0x41
                    decrow(bytes(data),n)
                decrow(bytes([lead])+b"\x80"*6,n)
        for code in (0,1,0x7f,0x80,0x7ff,0x800,0xd7ff,0xe000,0xffff,0x10000,0x10ffff):
            data=chr(code).encode("utf-8")
            for n in (-1,0,1,2,3,4,5):decrow(data+b"\x80"*7,n,b"pad")
        for i in range(2000):
            code=rng.randrange(0x110000)
            if 0xd800<=code<=0xdfff:continue
            decrow(chr(code).encode("utf-8"),4,rng.randbytes(i%8))
        def encrow(code,raw_max,null=False,offset=0):
            rc,want=encode_model(code,raw_max,null);old=b"\x91"*(offset+8);expected=old[:offset]+want+old[offset+len(want):]
            b=WriteGuard(old,True);direct=WriteGuard(old[offset:],True)
            try:
                dgot=f["utf32_to_utf8"](direct.base if null else direct.pointer,len(direct.data),code&MASK,raw_max&MASK,int(null));assert dgot==rc;direct.check(expected[offset:])
                got=f["utf32_to_utf8_at"](b.base if null else b.pointer,len(old),offset,code&MASK,raw_max&MASK,int(null));assert got==rc;b.check(expected)
                for _,original in refs:
                    z=WriteGuard(old,True)
                    try:ret=original(code&0xffffffff,None if null else z.pointer+offset,C.c_int(raw_max&0xffffffff).value)&MASK;assert ret==rc;z.check(expected)
                    finally:z.close()
                counts["encode"]+=1;counts["encode_EILSEQ"]+=rc==EILSEQ;counts["encode_EOVERFLOW"]+=rc==EOVERFLOW;counts["encode_null"]+=null
                counts["encode_negative_budget_success"]+=C.c_int(raw_max&0xffffffff).value<0 and 0<rc<1<<63
                stream.update(struct.pack("<Q",got)+expected)
            finally:b.close();direct.close()
        # Every BMP scalar including surrogate rejects; random supplementary
        # values and exact boundaries/invalid high bits.
        for code in range(65536):encrow(code,4,False,code%4)
        for code in (0,1,0x7f,0x80,0x7ff,0x800,0xd7ff,0xd800,0xdfff,0xe000,0xffff,0x10000,0x10ffff,0x110000,0xffffffff,0x100000041):
            for budget in (-2147483648,-1,0,1,2,3,4,5,0x100000000):
                for null in (False,True):encrow(code,budget,null,1)
        for i in range(5000):encrow(rng.randrange(0x110100),rng.randrange(-1,6),False,i%8)
        bad=0;dead=Guard(b"",True);b=WriteGuard(b"\x91"*4,True)
        try:
            assert f["utf8_to_utf32"](dead.base,0,0,b.pointer,4)==INVALID;bad+=1;b.check(b.data)
            g=Guard(b"\xe2\x82",True)
            try:
                assert f["utf8_to_utf32"](g.pointer,2,3,b.pointer,4)==INVALID;bad+=1;b.check(b.data)
                assert f["utf8_decode_token"](g.pointer,2,2,1)==INVALID;bad+=1
            finally:g.close()
            g=Guard(b"\x41",True)
            try:assert f["utf8_to_utf32"](g.pointer,1,0,b.pointer,3)==INVALID;bad+=1;b.check(b.data)
            finally:g.close()
            assert f["utf32_to_utf8"](dead.base,0,0x80,2,0)==INVALID;bad+=1
            assert f["utf32_to_utf8_at"](b.pointer,4,MASK,1,1,0)==INVALID;bad+=1;b.check(b.data)
        finally:dead.close();b.close()
        source=SRC.read_bytes();needle=b'  surrogate:u64 = const() {"value":55296}';assert source.count(needle)==1
        md=d/"wrong-scalar";md.mkdir();mf,mreport=hbuild(comp,md,{SRC.stem:source.replace(needle,b'  surrogate:u64 = const() {"value":0}')});g=Guard(b"\xed\xa0\x80",True);b=WriteGuard(b"\x91"*4,True)
        try:assert mf["utf8_to_utf32"](g.pointer,3,3,b.pointer,4)==3;b.check(struct.pack("<I",0xd800));assert decode_model(g.data,3)[0]==EILSEQ
        finally:g.close();b.close()
        assert hreport["modules"][1]["object_sha256"]==mreport["modules"][1]["object_sha256"]
    report={"status":"PASS","scope":"ordinary NLS caller UTF scalar only; no filesystem, NLS registration or kernel operation","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","original_locks":{p:dict(sha256=s,git_blob=b) for p,(s,b) in LOCK.items()},"compiler_sha256":COMPILER_SHA,"source_sha256":sha(SRC.read_bytes()),"counts":counts,"native_calls":2*(counts["decode"]+counts["encode"]),"original_c_comparisons":3*(counts["decode"]+counts["encode"]),"adapter_no_write_refusals":bad,"result_stream_sha256":stream.hexdigest(),"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_surrogate_rule":{"linked_sha256":mreport["linked_sha256"],"provider_object_unchanged":True},"production_symbols_replaced":0,"full_linux":"HOLD"}
    args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({"counts":counts,"native_calls":report["native_calls"],"original_c_comparisons":report["original_c_comparisons"]}))
if __name__=="__main__":main()
