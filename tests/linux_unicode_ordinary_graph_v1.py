#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small linked ordinary Unicode cluster and cross-profile byte semantics."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v2 import build_graph
import linux_unaligned_fixed_native_v1 as unaligned
import linux_ucs2_string_native_v1 as ucs2
import linux_nls_utf_scalar_native_v1 as scalar
import linux_nls_utf_stream_native_v1 as stream
import linux_nls_default_values_native_v1 as default
import argparse,json,re,struct,tempfile,hashlib
from pathlib import Path
assert __debug__
def graph(comp,d,mutated=False):
    pins={}
    for p in ("native-linux-ucs2-string-v1","native-linux-nls-utf-scalar-v1","native-linux-nls-utf-stream-v1","native-linux-nls-default-values-v1"):
        for r in json.loads((ROOT/"compatibility"/(p+"-linux-source-lock.json")).read_text())["native_modules"]:
            n=r["module"]
            if n in pins:assert pins[n]==r
            pins[n]=r
    rows=[dict(r,source=(ROOT/"src"/(n+".hepta")).read_bytes()) for n,r in sorted(pins.items())]
    p=unaligned.SRC.read_bytes();r=b'l_ord:u64 = select(l_big,l_reverse,l_i)';w=b'st_ord:u64 = select(st_big,st_reverse,st_i)';assert p.count(r)==p.count(w)==1
    m={unaligned.SRC.stem:p.replace(r,b'l_ord:u64 = select(l_big,l_i,l_reverse)').replace(w,b'st_ord:u64 = select(st_big,st_i,st_reverse)')} if mutated else None
    return build_graph(comp,rows,d,39,16,m)
def coverage():
    u=locked(ucs2.BASE/"lib/ucs2_string.c",*ucs2.LOCK["lib/ucs2_string.c"])
    n=locked(scalar.BASE/"fs/nls/nls_base.c",*scalar.LOCK["fs/nls/nls_base.c"]);h=locked(scalar.BASE/"include/linux/nls.h",*scalar.LOCK["include/linux/nls.h"])
    udefs=re.findall(r"^(?:unsigned long|ssize_t|int)\s+(ucs2_\w+)\([^;{}]*?\)\s*\{",u,re.M)
    assert set(udefs)=={"ucs2_"+op for op in ucs2.OPS} and len(udefs)==7
    pattern=r"^(?P<static>static )?(?P<inline>inline )?(?:struct nls_table\s*\*|unsigned long |void |int )\s*(?P<name>\w+)\([^;{}]*?\)\s*\{"
    defs=list(re.finditer(pattern,n,re.M));assert len(defs)==14,[(m["name"]) for m in defs]
    direct={"utf8_to_utf32","utf32_to_utf8","utf8s_to_utf16s","utf16s_to_utf8s"}
    local={"uni2char","char2uni","put_utf16","get_utf16"}
    rows=[]
    for m in defs:
        name=m["name"];target="native_linux_"+name+"_v1" if name in direct else "native_linux_nls_default_"+name+"_v1" if name in ("uni2char","char2uni") else None
        rows.append(dict(original_function=name,source_line=n.count("\n",0,m.start())+1,static=bool(m["static"]),inline=bool(m["inline"]),native_candidate=target,status="ordinary direct bounded" if name in direct else "ordinary fixed default/private semantics" if name in local else "HOLD registry/module/kernel operation",production_adopted=False))
    header_names=re.findall(r"^static inline\b[^{};]*?\b(nls_\w+)\s*\(",h,re.M);assert len(header_names)==4
    return {"linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","ucs2_source":{"sha256":ucs2.LOCK["lib/ucs2_string.c"][0],"explicit_definitions":len(udefs),"ordinary_direct_candidates":udefs},"nls_source":{"sha256":scalar.LOCK["fs/nls/nls_base.c"][0],"explicit_definitions":len(defs),"ordinary_global_candidates":4,"ordinary_private_semantics":4,"held_definitions":6,"functions":rows,"fixed_default_header_profiles":header_names},"production_symbols_replaced":0,"full_linux":"HOLD"}
def smoke(f,refs):
    seen=set();calls=0;streamhash=hashlib.sha256();comparisons=0
    def call(op,*args):
        nonlocal calls
        n="native_linux_"+op+"_v1";rc=f[n](*args);seen.add(n);calls+=1;streamhash.update(n.encode()+b"\0"+struct.pack("<Q",rc&MASK));return rc
    for e,w in unaligned.PROFILES:
        n=e+str(w);value=1<<(w-1);order="little" if e=="le" else "big";data=b"!"+value.to_bytes(w//8,order);g=Guard(data,True);b=WriteGuard(data,True)
        try:
            assert call("get_unaligned_"+n,g.pointer,len(data),1)==value
            assert call("put_unaligned_"+n,b.pointer,len(data),1,value+1)==0;b.check(b"!"+(value+1).to_bytes(w//8,order))
            if w==64:
                z=WriteGuard(b"\x91"*8,True)
                try:assert call("get_unaligned_"+n+"_checked",g.pointer,len(data),1,z.pointer,8)==0;z.check(value.to_bytes(8,"little"))
                finally:z.close()
        finally:g.close();b.close()
    # Actual legacy UCS2 surrogate encoding is intentionally not the
    # same as NLS strict Unicode. Pass one actual native result onward.
    g=Guard(ucs2.pack([0xd800,0]),True);out=WriteGuard(b"\x91"*4,True);dst=WriteGuard(b"\x91"*4,True);copy=WriteGuard(b"\x91"*4,True)
    try:
        assert call("ucs2_strnlen",g.pointer,4,1)==1 and call("ucs2_strlen",g.pointer,4)==1 and call("ucs2_strsize",g.pointer,4,4)==2
        assert call("ucs2_strncmp",g.pointer,4,g.pointer,4,2)==0
        assert call("ucs2_strscpy",copy.pointer,4,g.pointer,4,2)==1;copy.check(g.data)
        assert call("ucs2_utf8size",g.pointer,4)==3
        assert call("ucs2_as_utf8",out.pointer,4,g.pointer,4,4)==3;out.check(b"\xed\xa0\x80\0")
        assert call("utf8_to_utf32",out.pointer,3,3,dst.pointer,4)==scalar.EILSEQ;dst.check(dst.data)
        assert call("utf8_decode_token",out.pointer,3,0,3)==scalar.EILSEQ
        for ur,sr in zip(refs["ucs2"],refs["scalar"]):
            b=WriteGuard(b"\x91"*4,True);v=C.c_uint32(0x91919191)
            try:assert ur["as_utf8"](b.pointer,g.pointer,4)==3;b.check(b"\xed\xa0\x80\0");assert sr[0](b.pointer,3,C.byref(v))&MASK==scalar.EILSEQ and v.value==0x91919191;comparisons+=2
            finally:b.close()
    finally:g.close();out.close();dst.close();copy.close()
    b=WriteGuard(b"\x91"*6,True)
    try:
        assert call("utf32_to_utf8",b.pointer,6,0x100,2,0)==2;b.check(b"\xc4\x80"+b"\x91"*4)
        assert call("utf32_to_utf8_at",b.pointer,6,2,0x41,1,0)==1;b.check(b"\xc4\x80A"+b"\x91"*3)
    finally:b.close()
    # Actual UTF8 -> endian UTF16 -> UTF8 pair flow, plus original C
    # composition on the same data and isolated buffers.
    src=Guard(b"A\xf0\x90\x80\x80\0",True)
    try:
        for e in (0,2):
            code=stream.make16([65,0xd800,0xdc00],e);b=WriteGuard(b"\x91"*8,True);out=WriteGuard(b"\x91"*6,True)
            try:
                assert call("utf8s_to_utf16s",src.pointer,6,b.pointer,8,stream.limits(6,4),e)==3;b.check(code+b"\x91"*2)
                assert call("utf16s_to_utf8s",b.pointer,6,out.pointer,6,stream.limits(3,6),e)==5;out.check(src.data[:5]+b"\x91")
                for r in refs["stream"]:
                    x=WriteGuard(b"\x91"*8,True);y=WriteGuard(b"\x91"*6,True)
                    try:
                        assert r["utf8s_to_utf16s"](src.pointer,6,e,x.pointer,4)==3;x.check(code+b"\x91"*2)
                        assert r["utf16s_to_utf8s"](x.pointer,3,e,y.pointer,6)==5;y.check(src.data[:5]+b"\x91");comparisons+=2
                    finally:x.close();y.close()
            finally:b.close();out.close()
    finally:src.close()
    g=Guard(stream.make16([0xd800,65,0xdc00,66,0],2),True);b=WriteGuard(b"\x91"*4,True)
    try:assert call("utf16s_to_utf8s",g.pointer,10,b.pointer,4,stream.limits(5,4),2)==2;b.check(b"AB\x91\x91")
    finally:g.close();b.close()
    b=WriteGuard(b"\x91"*2,True);g=Guard(b"\0",True);x=Guard(b"A\0Z",True);y=Guard(b"a\0z",True)
    try:
        assert call("nls_default_uni2char",b.pointer,2,0x100,1)==default.EINVAL;b.check(b.data)
        assert call("nls_default_char2uni",g.pointer,1,b.pointer,2,0)==default.EINVAL;b.check(b"\0\0")
        assert call("nls_default_tolower",0xc0)==0xc0 and call("nls_default_toupper",0xe0)==0xe0
        assert call("nls_default_strnicmp",x.pointer,3,y.pointer,3,3)==0 and call("nls_default_nullsize")==1
        for r in refs["default"]:
            z=WriteGuard(b"\x91"*2,True)
            try:assert r["uni2char"](0x100,z.pointer,1)&MASK==default.EINVAL;z.check(z.data);assert r["char2uni"](g.pointer,0,z.pointer)&MASK==default.EINVAL;z.check(b"\0\0");comparisons+=2
            finally:z.close()
    finally:b.close();g.close();x.close();y.close()
    assert seen==set(f)
    return {"unique_exports_exercised":len(seen),"native_calls":calls,"selected_cross_original_c_comparisons":comparisons,"call_result_stream_sha256":streamhash.hexdigest()}
def negative(f):
    name=lambda op:f["native_linux_"+op+"_v1"];g=Guard(ucs2.pack([65,0]),True);letter=Guard(b"A",True);out=WriteGuard(b"\x91"*4,True);buf=WriteGuard(b"\x91"*2,True);b=WriteGuard(b"\x91"*2,True)
    try:
        assert name("ucs2_utf8size")(g.pointer,4)==3
        assert name("utf8_to_utf32")(letter.pointer,1,1,out.pointer,4)==1;out.check(b"\0\0\0A")
        assert name("utf8s_to_utf16s")(letter.pointer,1,buf.pointer,2,stream.limits(1,1),0)==1;buf.check(b"\0A")
        assert name("nls_default_char2uni")(letter.pointer,1,b.pointer,2,0)==1;b.check(b"\0A")
    finally:g.close();letter.close();out.close();buf.close();b.close()
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);p.add_argument("--coverage",type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    cov=coverage();a.coverage.write_text(json.dumps(cov,indent=2,sort_keys=True)+"\n")
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);gd=d/"g";gd.mkdir();f,b=graph(comp,gd);refs={}
        for name,module in (("ucs2",ucs2),("scalar",scalar),("stream",stream),("default",default)):
            path=d/name;path.mkdir();refs[name]=module.cbuild(path)[0]
        r=smoke(f,refs)
        md=d/"wrong";md.mkdir();mf,mb=graph(comp,md,True);negative(mf)
        good={r["module"]:r["object_sha256"] for r in b["modules"]};bad={r["module"]:r["object_sha256"] for r in mb["modules"]};assert [n for n in good if good[n]!=bad[n]]==[unaligned.SRC.stem]
        report={"status":"PASS","scope":"ordinary Unicode 5 module reduced graph, actual cross-profile byte semantics only; no all-aggregate corpus rerun","compiler_sha256":COMPILER_SHA,"coverage_sha256":sha(a.coverage.read_bytes()),"graph":b,"smoke":r,"shared_wrong_endian_provider_detected_by_four_consumer_modules":True,"other_objects_unchanged":4,"wrong_provider_object_sha256":bad[unaligned.SRC.stem],"production_symbols_replaced":0,"full_linux":"HOLD"}
        a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(r))
if __name__=="__main__":main()
