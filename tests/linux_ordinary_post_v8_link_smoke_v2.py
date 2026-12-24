#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""All selected 62 ordinary modules actual two-order link and targeted smoke."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_string_move_native_v1 import link
from linux_ordinary_graph_builder_v2 import build_graph
import linux_ordinary_post_v8_link_smoke_v1 as old
import linux_unicode_ordinary_graph_v1 as unicode
import linux_ucs2_string_native_v1 as ucs2
import linux_nls_utf_scalar_native_v1 as scalar
import linux_nls_utf_stream_native_v1 as stream
import linux_nls_default_values_native_v1 as default
import linux_nls_cp437_native_v1 as cp437
import linux_nls_singlebyte_native_v1 as single
import argparse,json,hashlib,struct,tempfile
from pathlib import Path
assert __debug__
INV=ROOT/"compatibility/native-linux-ordinary-post-v8-coverage-v2.json"
def codepage_refs(d):
    result={}
    raw=locked(cp437.ORIGINAL,cp437.ORIGINAL_SHA,cp437.ORIGINAL_BLOB);tables,reverse=cp437.read_tables(raw)
    p=d/"cp437";p.mkdir();refs,_,_=cp437.cbuild(p,raw);result["cp437"]=(tables,reverse,refs,0x80)
    for tag,x in (("iso8859_1",0xc0),("cp1251",0x88)):
        name,s,b,k=single.PROFILES[tag];single.PAGES=k;raw=locked(single.BASE/name,s,b);tables,reverse=single.read_tables(raw)
        p=d/tag;p.mkdir();refs,_,_=single.cbuild(p,raw);result[tag]=(tables,reverse,refs,x)
    return result
def cp_smoke(f,reference):
    seen=set();calls=0;comp=0;digest=hashlib.sha256()
    def call(tag,op,*args):
        nonlocal calls
        n="native_linux_nls_"+tag+"_"+op+"_v1";v=f[n](*args);seen.add(n);calls+=1;digest.update(n.encode()+b"\0"+struct.pack("<Q",v&MASK));return v
    for tag,(tables,pages,refs,x) in reference.items():
        def byte_for(code):return tables[pages[code>>8]][code&255] if code>>8 in pages else 0
        def lower(v):return tables["charset2lower"][v] or v
        def upper(v):return tables["charset2upper"][v] or v
        g=Guard(bytes([x]),True);z=WriteGuard(b"\x91"*2,True);o=WriteGuard(b"\x91"*2,True)
        try:
            code=tables["charset2uni"][x];rc=1 if code else cp437.EINVAL
            assert call(tag,"char2uni",g.pointer,1,z.pointer,2,0)==rc;z.check(struct.pack("<H",code))
            back=byte_for(code);expected=bytes([back])+b"\x91" if back else o.data;rc2=1 if back else cp437.EINVAL
            assert call(tag,"uni2char",o.pointer,2,code,1)==rc2;o.check(expected)
            for r in refs:
                dst=WriteGuard(b"\x91"*2,True);out=WriteGuard(b"\x91"*2,True)
                try:
                    assert r["char2uni"](g.pointer,0,dst.pointer)&MASK==rc;dst.check(struct.pack("<H",code))
                    assert r["uni2char"](code,out.pointer,1)&MASK==rc2;out.check(expected);comp+=2
                finally:dst.close();out.close()
        finally:g.close();z.close();o.close()
        lo=lower(x);hi=upper(x)
        assert call(tag,"tolower",x)==lo and call(tag,"toupper",x)==hi
        a=Guard(bytes([x,0,65]),True);b=Guard(bytes([lo,0,97]),True)
        try:
            wanted=int(any(lower(i)!=lower(j) for i,j in zip(a.data,b.data)))
            assert call(tag,"strnicmp",a.pointer,3,b.pointer,3,3)==wanted
            assert call(tag,"nullsize")==1
            for r in refs:
                assert r["tolower"](x)==lo and r["toupper"](x)==hi and r["strnicmp"](a.pointer,b.pointer,3)==wanted and r["nullsize"]()==1;comp+=4
        finally:a.close();b.close()
        if tag=="cp1251":
            # Preserve a non-identity original reverse alias through the
            # actual native ordinary callback pair.
            b=WriteGuard(b"\x91",True);z=WriteGuard(b"\x91"*2,True)
            try:
                assert call(tag,"uni2char",b.pointer,1,0x491,1)==1;b.check(b"\xa5")
                assert call(tag,"char2uni",b.pointer,1,z.pointer,2,1)==1;z.check(struct.pack("<H",0x490))
                for r in refs:
                    x=WriteGuard(b"\x91",True);y=WriteGuard(b"\x91"*2,True)
                    try:assert r["uni2char"](0x491,x.pointer,1)==1;x.check(b"\xa5");assert r["char2uni"](x.pointer,1,y.pointer)==1;y.check(struct.pack("<H",0x490));comp+=2
                    finally:x.close();y.close()
            finally:b.close();z.close()
    return seen,dict(unique_exports_exercised=len(seen),native_calls=calls,selected_original_c_comparisons=comp,call_result_stream_sha256=digest.hexdigest())
def smoke(f,refs,cprefs):
    past=json.loads(old.INVENTORY.read_text())["selected_inventory"];old_names={e for r in past["modules_and_object_pins"] for e in r["exports"]}
    u=json.loads((ROOT/"compatibility/native-linux-unicode-ordinary-graph-v1.json").read_text());unames={e for r in u["selected_modules"] for e in r["exports"]}
    r0=old.smoke({n:f[n] for n in old_names});r1=unicode.smoke({n:f[n] for n in unames},refs);cpnames,r2=cp_smoke(f,cprefs)
    assert old_names|unames|cpnames==set(f);assert len(cpnames)==18 and len(unames-old_names)==19 and len(old_names)==171
    return {"all_unique_exports_exercised":len(set(f)),"total_native_calls_including_overlap":r0["calls"]+r1["native_calls"]+r2["native_calls"],"old_55_smoke":r0,"unicode_cross_smoke":r1,"codepage_smoke":r2,"selected_original_c_comparisons":r1["selected_cross_original_c_comparisons"]+r2["selected_original_c_comparisons"]}
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    inv=json.loads(INV.read_text());rows=[dict(module=r["module"],source=(ROOT/"src"/(r["module"]+".hepta")).read_bytes(),source_sha256=r["source_sha256"],object_sha256=r["object_sha256"]) for r in inv["selected_modules"]]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);f,b=build_graph(comp,rows,d,208,140)
        refs={}
        for name,module in (("ucs2",ucs2),("scalar",scalar),("stream",stream),("default",default)):
            pp=d/name;pp.mkdir();refs[name]=module.cbuild(pp)[0]
        cpd=d/"codepages";cpd.mkdir();cprefs=codepage_refs(cpd)
        r=smoke(f,refs,cprefs)
        paths=[d/(x["module"]+".o") for x in rows];rso=link(d,list(reversed(paths)),"reverse-order.so");rso2=link(d,list(reversed(paths)),"reverse-order-replay.so");assert rso.read_bytes()==rso2.read_bytes()
        assert {line.split()[-1] for line in run("nm","-D","--defined-only",str(rso)).decode().splitlines()}==set(f)
        lib=C.CDLL(str(rso));rf={}
        for n,func in f.items():
            fn=getattr(lib,n);fn.argtypes=func.argtypes;fn.restype=func.restype;rf[n]=fn
        rr=smoke(rf,refs,cprefs);assert r==rr
        report={"status":"PASS","scope":"all selected 62 ordinary object actual typed links in both orders and every export smoke, not full original-C corpus","compiler_sha256":COMPILER_SHA,"inventory_sha256":sha(INV.read_bytes()),"graph":b,"forward_smoke":r,"reverse_linked_sha256":sha(rso.read_bytes()),"reverse_linked_bytes":rso.stat().st_size,"reverse_duplicate_byte_identical":True,"reverse_linked_relocations":0,"reverse_smoke":rr,"actual_both_link_orders_same_observations":True,"complete_selected_original_c_corpus":"NOT_RUN","production_symbols_replaced":0,"full_linux":"HOLD"}
        a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({"status":"PASS","modules":len(b["modules"]),"exports":b["unique_exports"],"relocations":b["native_import_relocations"],"smoke":r,"reverse_linked_sha256":report["reverse_linked_sha256"]}))
if __name__=="__main__":main()
