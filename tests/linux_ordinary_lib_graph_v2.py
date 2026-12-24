#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Consolidated ordinary native Linux library graph, preserving historical v1."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
import linux_string_graph_native_v1 as string_graph
import linux_hex_uuid_graph_native_v1 as conversion_graph
import linux_hex_native_v1 as hexlib
import linux_uuid_parse_native_v1 as uuidlib
import linux_bcd_native_v1 as bcd
import linux_ctype_native_v1 as ctype
from author_linux_ctype_v1 import data_table
import argparse
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
OUT=ROOT/"validation/native-linux-ordinary-lib-graph-v2-20261224"
MANIFEST=ROOT/"compatibility/native-linux-ordinary-lib-graph-v2.json"
H=conversion_graph.H;Q=conversion_graph.Q
BCD=json.loads((ROOT/"validation/native-linux-bcd-v1-20261224/report.json").read_text())
CTYPE=json.loads((ROOT/"validation/native-linux-ctype-v1-20261224/report.json").read_text())
STR=json.loads((ROOT/"validation/native-linux-string-v1-20261224/report-graph.json").read_text())
assert __debug__

SUBSTITUTES={
    "linux_string_search_v1":"linux_string_search_ctype_link_v2",
    "linux_string_compare_v1":"linux_string_compare_ctype_link_v2",
    "linux_uuid_parse_v1":"linux_uuid_parse_ctype_link_v2",
}
def roster():
    rows=[]
    for name,report,source_key,build_key,object_key in string_graph.MODULES:
        prior=string_graph.PAST[report]
        selected=SUBSTITUTES.get(name,name)
        rows.append({"historical_module":name,"module":selected,"source":(ROOT/"src"/(selected+".hepta")).read_bytes(),
                     "old_source_sha256":prior[source_key],"old_object_sha256":prior[build_key][object_key]})
    for name,source,source_sha,obj_sha in (
        ("linux_hex_digit_v1",hexlib.DIGIT,H["digit_source_sha256"],H["build"]["digit_object_sha256"]),
        ("linux_hex_buffer_v1",hexlib.BUFFER,H["buffer_source_sha256"],H["build"]["buffer_object_sha256"]),
        ("linux_uuid_parse_v1",uuidlib.SOURCE,Q["source_sha256"],Q["build"]["caller_object_sha256"]),
        ("linux_bcd_v1",bcd.SOURCE,BCD["source_sha256"],BCD["build"]["object_sha256"]),
        ("linux_ctype_v1",ctype.SOURCE,CTYPE["source_sha256"],CTYPE["build"]["object_sha256"])):
        selected=SUBSTITUTES.get(name,name)
        actual=ROOT/"src"/(selected+".hepta")
        rows.append({"historical_module":name,"module":selected,"source":actual.read_bytes(),
                     "old_source_sha256":source_sha,"old_object_sha256":obj_sha})
    assert len(rows)==18
    return rows

def graph(comp,roster,d,wrong_ctype=None):
    exports={};edges=[];records=[];objects=[]
    for row in roster:
        name=row["module"]
        source=wrong_ctype if name=="linux_ctype_v1" and wrong_ctype is not None else row["source"]
        raw=native(comp,source)
        if row["historical_module"]==name and not (name=="linux_ctype_v1" and wrong_ctype is not None):
            assert sha(source)==row["old_source_sha256"] and sha(raw)==row["old_object_sha256"],name
        elif row["historical_module"]!=name:
            assert sha(source)!=row["old_source_sha256"] and sha(raw)!=row["old_object_sha256"],name
        obj=d/(name+".o");obj.write_bytes(raw);objects.append(obj)
        ap=d/(name+".abi")
        run("objcopy","--dump-section",".hia.abi="+str(ap),str(obj),str(d/(name+"-abi-readback.o")))
        assert obj.read_bytes()==raw
        abi=ap.read_bytes()
        abirow=abi_records(abi,struct.unpack_from("<Q",abi,16)[0])
        imports={};local={}
        for r in abirow:
            signature=(r["parameters"],r["result"],r["effects"])
            symbol=r["name"]
            if r["kind"]==2:
                assert symbol not in exports;exports[symbol]=(name,signature);local[symbol]=signature
            else:
                assert r["kind"]==1 and symbol not in imports;imports[symbol]=signature
        text=run("readelf","-Wr",str(obj)).decode()
        targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",text)
        assert len(targets)==len(re.findall(r"\bR_X86_64_\w+",text)) and set(targets)==set(imports)
        for target in targets:edges.append((name,target,imports[target]))
        records.append({"module":name,"historical_module":row["historical_module"],
                        "source_sha256":sha(source),"object_sha256":sha(raw),"object_bytes":len(raw),
                        "prior_source_sha256":row["old_source_sha256"],"prior_object_sha256":row["old_object_sha256"],
                        "exports":sorted(local),"imports":sorted(imports),"import_relocations":targets})
    for name,symbol,signature in edges:
        assert exports[symbol][1]==signature
    assert len(exports)==62 and len(edges)==21
    shared_ct=[(n,s) for n,s,_ in edges if exports[s][0]=="linux_ctype_v1"]
    assert sorted(shared_ct)==sorted([
        ("linux_string_search_ctype_link_v2","native_linux_tolower_v1"),
        ("linux_string_search_ctype_link_v2","native_linux_tolower_v1"),
        ("linux_string_compare_ctype_link_v2","native_linux_tolower_v1"),
        ("linux_string_compare_ctype_link_v2","native_linux_tolower_v1"),
        ("linux_uuid_parse_ctype_link_v2","native_linux_isxdigit_v1")])
    so=link(d,objects,"ordinary-lib.so")
    so2=link(d,objects,"ordinary-lib-replay.so")
    assert so.read_bytes()==so2.read_bytes()
    assert {line.split()[-1] for line in run("nm","-D","--defined-only",str(so)).decode().splitlines()}==set(exports)
    missing=[]
    if wrong_ctype is None:
        for name in sorted({exports[symbol][0] for _,symbol,_ in edges}):
            r=subprocess.run(["ld","-shared","--no-undefined",*(str(obj) for obj in objects if obj.stem!=name),
                              "-o",str(d/"missing.so")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            assert r.returncode
            missing.append(name)
    lib=C.CDLL(str(so));fns={}
    for name,(_,signature) in exports.items():
        params,result,effects=signature
        assert result==1
        argtypes=[]
        for typ in params:
            if typ in (6,7):argtypes += [P,U]
            else:
                assert typ==1
                argtypes.append(U)
        fn=getattr(lib,name);fn.argtypes=argtypes;fn.restype=U;fns[name]=fn
    return fns,{"modules":records,"unique_exports":len(exports),"native_import_relocations":len(edges),
                "ctype_import_edges":[{"consumer_module":a,"symbol":b} for a,b in shared_ct],
                "provider_edges":[{"consumer_module":n,"symbol":s,"provider_module":exports[s][0]} for n,s,_ in edges],
                "linked_sha256":sha(so.read_bytes()),"linked_bytes":so.stat().st_size,"linked_relocations":0,
                "duplicate_link_byte_identical":True,"missing_provider_modules_rejected":missing}

def bcd_replay(fns,refs):
    counts={op:0 for op in bcd.OPS};stream=hashlib.sha256();roundtrip=0
    for n in range(256):
        for high in (0,1<<32,0xffffffffffffff00):
            raw=n|high
            actual=fns["bcd2bin"](raw);valid=fns["bcd_is_valid_u8"](raw)
            assert actual==bcd.bcd_model(raw) and valid==bcd.valid_model(raw)
            assert all(r[0](n)==actual and r[2](n)==valid and r[3](n)==actual for r in refs)
            counts["bcd2bin"]+=1;counts["bcd_is_valid_u8"]+=1
            stream.update(struct.pack("<QQ",actual,valid))
    values=list(range(65536))
    for k in range(1,104):
        boundary=((1<<32)*k+102)//103
        values.extend(x for x in range(boundary-2,boundary+3) if 0<=x<=bcd.MASK32)
    rng=random.Random(241225)
    values.extend(rng.getrandbits(64) for _ in range(10000))
    values.extend((bcd.MASK32,bcd.MASK32-1,1<<32,(1<<64)-1))
    for raw in values:
        actual=fns["bin2bcd"](raw);want=bcd.bin_model(raw)
        assert actual==want and all(r[1](raw&bcd.MASK32)==want for r in refs)
        counts["bin2bcd"]+=1;stream.update(struct.pack("<Q",actual))
        if raw<100:
            assert fns["bcd2bin"](actual)==raw and fns["bcd_is_valid_u8"](actual)==1
            assert all(r[4](raw)==actual for r in refs)
            roundtrip+=1
    assert counts==BCD["valid_rows_by_export"] and roundtrip==BCD["decimal_roundtrip_rows"]
    assert stream.hexdigest()==BCD["result_stream_sha256"]
    return {"calls":sum(counts.values()),"counts":counts,"original_c_comparisons":BCD["original_c_comparisons"],
            "result_stream_sha256":stream.hexdigest()}

def ctype_replay(fns,refs):
    table=data_table();counts={op:0 for op in ctype.OPS};stream=hashlib.sha256()
    values=[]
    for byte in range(256):
        values.extend((byte,byte|0x100,byte|(1<<32),byte|0xffffffffffffff00))
    rng=random.Random(2416124)
    values.extend(rng.getrandbits(64) for _ in range(10000))
    values.extend((0,0x7fffffff,0x80000000,0xffffffff,0x100000030,0x130,0xffffffffffffffff))
    for raw in values:
        for op in ctype.OPS:
            actual=fns[op](raw);want=ctype.model(op,raw,table)
            assert actual==want and all(r[op](C.c_int(raw&0xffffffff).value)==want for r in refs)
            counts[op]+=1;stream.update(struct.pack("<Q",actual))
    assert counts==CTYPE["valid_rows_by_export"] and stream.hexdigest()==CTYPE["result_stream_sha256"]
    return {"calls":sum(counts.values()),"counts":counts,"original_c_comparisons":CTYPE["original_c_comparisons"],
            "result_stream_sha256":stream.hexdigest()}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    ap.add_argument("--write-manifest",action="store_true")
    args=ap.parse_args()
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    selected=roster()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,build=graph(comp,selected,d)
        manifest={"schema":"heptakernel.ordinary-linux-lib-graph.v2","full_linux_acceptance":"HOLD",
                  "production_kernel_dispatch":"HOLD","production_ctype_data_symbol_replaced":False,
                  "v1_history_retained":True,"variant_selection":"v2 substitutes are mutually exclusive with historical same-ABI v1 sources",
                  "selected_modules":build["modules"],"native_import_relocations":build["native_import_relocations"],
                  "unique_exports":build["unique_exports"],"ctype_import_edges":build["ctype_import_edges"],
                  "linked_sha256":build["linked_sha256"],"scope":"ordinary native x86-64 checked semantic candidate graph"}
        if args.write_manifest:MANIFEST.write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
        else:assert json.loads(MANIFEST.read_text())==manifest
        string_names={sym for m in STR["build"]["modules"] for sym in m["exports"]}
        string_fns={k:fns[k] for k in string_names}
        boundary=string_graph.graph_boundary(string_fns)
        sd=d/"string";sd.mkdir()
        sr=string_graph.graph_replay(string_fns,sd)
        assert sum(x["valid_rows"] for x in sr)==STR["valid_rows"]
        assert sum(x["original_c_comparisons"] for x in sr)==STR["original_c_comparisons"]
        names=lambda n: fns["native_linux_"+n+"_v1"]
        conversion={op:names(op) for op in ("hex_to_bin","hex2bin","bin2hex","uuid_is_valid","uuid_parse","guid_parse")}
        hd=d/"hex";hd.mkdir();hrefs,_,_=hexlib.cbuild(hd)
        ud=d/"uuid";ud.mkdir();urefs,_,_=uuidlib.cbuild(ud)
        hr=conversion_graph.replay_hex(conversion,hrefs);ur=conversion_graph.replay_uuid(conversion,urefs)
        bd=d/"bcd";bd.mkdir();brefs,_,_=bcd.cbuild(bd)
        cd=d/"ctype";cd.mkdir();crefs,_,_=ctype.cbuild(cd)
        bf={op:names(op) for op in bcd.OPS};cf={op:names(op) for op in ctype.OPS}
        br=bcd_replay(bf,brefs);cr=ctype_replay(cf,crefs)
        g=Guard(b"",True)
        try:
            p=g.base
            assert conversion["hex_to_bin"](0)==MASK
            assert conversion["hex2bin"](p,0,p,0,0)==0
            assert conversion["bin2hex"](p,0,p,0,0)==0
            assert conversion["uuid_is_valid"](p,0)==INVALID
            assert conversion["uuid_parse"](p,0,p,0)==INVALID
            assert conversion["guid_parse"](p,0,p,0)==INVALID
        finally:g.close()
        assert bf["bcd2bin"](0x99)==99 and bf["bin2bcd"](99)==0x99 and bf["bcd_is_valid_u8"](0xff)==0
        table=data_table()
        for op in ctype.OPS:assert cf[op](65)==ctype.model(op,65,table)
        # Remove both uppercase and xdigit flags for ASCII A in the actual
        # common ctype provider. All three v2 consumer objects remain exact.
        ctype_source=next(row["source"] for row in selected if row["module"]=="linux_ctype_v1")
        word=int.from_bytes(table[64:72],"little")
        needle=f't8_9_word:u64 = const() {{"value":{word}}}'.encode()
        assert ctype_source.count(needle)==1
        wrong=ctype_source.replace(needle,f't8_9_word:u64 = const() {{"value":{word^(0x41<<8)}}}'.encode())
        neg=d/"wrong-canonical-provider";neg.mkdir()
        mf,mb=graph(comp,selected,neg,wrong)
        expected={r["module"]:r["object_sha256"] for r in build["modules"]}
        bad_objects={r["module"]:r["object_sha256"] for r in mb["modules"]}
        assert [name for name in expected if expected[name]!=bad_objects[name]]==["linux_ctype_v1"]
        a=Guard(b"A\0",True);b=Guard(b"a\0",True);empty=Guard(b"\0",True)
        uuid=Guard(b"A1234567-89ab-cdef-0123-456789abcdef",True);out=WriteGuard(b"\x91"*16,True)
        try:
            assert names("strncasecmp")(a.pointer,2,b.pointer,2,1)==0
            assert mf["native_linux_strncasecmp_v1"](a.pointer,2,b.pointer,2,1)==(-32)&MASK
            assert names("strcasecmp")(empty.pointer,1,a.pointer,2)==(-97)&MASK
            assert mf["native_linux_strcasecmp_v1"](empty.pointer,1,a.pointer,2)==(-65)&MASK
            assert names("uuid_is_valid")(uuid.pointer,36)==1
            assert mf["native_linux_uuid_is_valid_v1"](uuid.pointer,36)==0
            assert mf["native_linux_uuid_parse_v1"](uuid.pointer,36,out.pointer,16)==uuidlib.EINVALID
            out.check(out.data)
        finally:a.close();b.close();empty.close();uuid.close();out.close()
        total=STR["valid_rows"]+hr["calls"]+ur["calls"]+br["calls"]+cr["calls"]
        c_total=STR["original_c_comparisons"]+hr["original_c_comparisons"]+ur["original_c_comparisons"]+br["original_c_comparisons"]+cr["original_c_comparisons"]
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary consolidated native string/hex/UUID/BCD/ctype graph",
                "compiler_sha256":COMPILER_SHA,"manifest_sha256":sha(MANIFEST.read_bytes()),"build":build,
                "string_suite_replays":sr,"hex_replay":hr,"uuid_replay":ur,"bcd_replay":br,"ctype_replay":cr,
                "native_calls_or_sequence_steps":total,"original_c_comparisons":c_total,
                "all_prior_result_streams_identical":True,"boundary_exports":len(boundary)+6+len(bcd.OPS)+len(ctype.OPS),
                "shared_wrong_ctype_provider_all_three_consumers_detected":True,
                "unchanged_objects_in_wrong_provider_graph":17,"wrong_ctype_provider_object_sha256":bad_objects["linux_ctype_v1"],
                "production_ctype_data_symbol_replaced":False,"production_kernel_dispatch":"HOLD"}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":report["status"],"exports":build["unique_exports"],"modules":len(build["modules"]),
                          "relocations":build["native_import_relocations"],"native_calls_or_sequence_steps":total,
                          "original_c_comparisons":c_total,"linked_sha256":build["linked_sha256"],
                          "all_prior_result_streams_identical":True},sort_keys=True))

if __name__=="__main__":
    main()
