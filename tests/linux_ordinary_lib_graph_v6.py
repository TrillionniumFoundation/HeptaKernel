#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the exact v2 ordinary library graph with checked string helpers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,run,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_ordinary_lib_graph_v2 as v2
import linux_string_graph_native_v1 as strings
import linux_hex_uuid_graph_native_v1 as conversion
import linux_hex_native_v1 as hexlib
import linux_uuid_parse_native_v1 as uuidlib
import linux_bcd_native_v1 as bcd
import linux_ctype_native_v1 as ctype
import linux_string_helpers_native_v1 as helpers
import linux_string_pad_case_native_v1 as pad
import linux_string_unescape_native_v1 as unescape
import linux_string_escape_native_v1 as escape
import linux_string_match_native_v1 as match
import linux_string_get_size_native_v1 as size
import linux_hex_dump_buffer_native_v1 as dump
import linux_string_unescape_any_native_v1 as any_unescape
import linux_string_escape_wrappers_native_v2 as esc_wrap
import linux_mac_pton_native_v1 as mac
import linux_base64_native_v1 as base64lib
import linux_parser_basic_native_v1 as parser
import linux_match_token_native_v1 as token
import linux_match_token_simple_link_native_v2 as token_link
import linux_match_unsigned_native_v1 as unsigned
import linux_match_signed_native_v1 as signed
import linux_strict_provider_graph_replay_v1 as strict
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

COMPILER_SHA=v2.COMPILER_SHA
V2=ROOT/"compatibility/native-linux-ordinary-lib-graph-v2.json"
V2_REPORT=ROOT/"validation/native-linux-ordinary-lib-graph-v2-20261224/report.json"
COVERAGE=ROOT/"compatibility/native-linux-string-helpers-v3-coverage.json"
PARSER_COVERAGE=ROOT/"compatibility/native-linux-parser-v1-coverage.json"
MANIFEST=ROOT/"compatibility/native-linux-ordinary-lib-graph-v6.json"
BASE=ROOT/"validation/native-linux-string-helpers-v1-20261224"
EXTRA=(
    ("linux_string_helpers_v1","report.json"),
    ("linux_string_pad_case_v1","report-pad-case.json"),
    ("linux_string_unescape_v1","report-unescape.json"),
    ("linux_string_escape_v1","report-escape.json"),
    ("linux_string_match_v1","report-match.json"),
)
PRIOR={name:json.loads((BASE/filename).read_text()) for name,filename in EXTRA}
V2_PREVIOUS=json.loads(V2_REPORT.read_text())
assert __debug__

def roster():
    rows=json.loads(V2.read_text())["selected_modules"]
    result=[{"module":r["module"],"source_sha256":r["source_sha256"],"object_sha256":r["object_sha256"],
             "source":(ROOT/"src"/(r["module"]+".hepta")).read_bytes()} for r in rows]
    for name,_ in EXTRA:
        r=PRIOR[name]
        result.append({"module":name,"source_sha256":r["source_sha256"],"object_sha256":r["build"]["caller_object_sha256"],
                       "source":(ROOT/"src"/(name+".hepta")).read_bytes()})
    r=json.loads((BASE/"report-get-size.json").read_text())
    result.append({"module":"linux_string_get_size_v1","source_sha256":r["source_sha256"],"object_sha256":r["build"]["object_sha256"],"source":size.SOURCE.read_bytes()})
    old_idx=next(i for i,r in enumerate(result) if r["module"]=="linux_string_escape_v1")
    old=result[old_idx]
    r=json.loads((BASE/"report-escape-wrappers.json").read_text())
    assert r["historical_source_sha256"]==old["source_sha256"]
    result[old_idx]={"module":"linux_string_escape_wrappers_v2","source_sha256":r["source_sha256"],"object_sha256":r["build"]["caller_object_sha256"],"source":esc_wrap.SOURCE.read_bytes()}
    r=json.loads((ROOT/"validation/native-linux-hex-v1-20261224/report-hex-dump.json").read_text())
    result.append({"module":"linux_hex_dump_buffer_v1","source_sha256":r["source_sha256"],"object_sha256":r["build"]["caller_object_sha256"],"source":dump.SOURCE.read_bytes()})
    r=json.loads((BASE/"report-unescape-any.json").read_text())
    result.append({"module":"linux_string_unescape_any_v1","source_sha256":r["source_sha256"],"object_sha256":r["build"]["object_sha256"]["wrapper"],"source":any_unescape.SOURCE.read_bytes()})
    assert len(result)==26
    pp=ROOT/"validation/native-linux-parser-v1-20261224"
    m=json.loads((ROOT/"validation/native-linux-mac-pton-v1-20261224/report.json").read_text())
    b=json.loads((ROOT/"validation/native-linux-base64-v1-20261224/report.json").read_text())
    p=json.loads((pp/"report-basic.json").read_text())
    t=json.loads((pp/"report-match-token-link-v2.json").read_text())
    u=json.loads((pp/"report-match-unsigned.json").read_text())
    q=json.loads((pp/"report-match-signed.json").read_text())
    additions=(
        ("linux_mac_pton_v1",mac.SOURCE,m["source_sha256"],m["build"]["object_sha256"]["linux_mac_pton_v1"]),
        ("linux_base64_v1",base64lib.SOURCE,b["source_sha256"],b["build"]["object_sha256"]),
        ("linux_parser_basic_v1",parser.SOURCE,p["source_sha256"],p["build"]["caller_object_sha256"]),
        ("linux_match_token_simple_link_v2",token_link.SOURCE,t["source_sha256"],t["build"]["object_sha256"]["match_token"]),
        ("linux_match_unsigned_v1",unsigned.SOURCE,u["source_sha256"],u["build"]["object_sha256"]["match_unsigned"]),
        ("linux_simple_number_v1",signed.SIMPLE,q["simple_source_sha256"],q["build"]["object_sha256"]["simple"]),
        ("linux_match_signed_v1",signed.SOURCE,q["source_sha256"],q["build"]["object_sha256"]["signed"]),
        ("linux_kstrtoull_v1",unsigned.U64_SOURCE,unsigned.U64_SHA,u["build"]["object_sha256"]["kstrtoull"]),
        ("linux_kstrto32_v1",unsigned.U32_SOURCE,unsigned.U32_SHA,u["build"]["object_sha256"]["kstrto32"]))
    for name,path,ss,os in additions:
        result.append({"module":name,"source_sha256":ss,"object_sha256":os,"source":path.read_bytes()})
    assert len(result)==35
    return result

def graph(comp,rows,d,wrong_ctype=None,wrong_simple=None):
    exports={};edges=[];records=[];objects=[]
    for row in rows:
        name=row["module"]
        wrong=(wrong_ctype is not None and name=="linux_ctype_v1") or (wrong_simple is not None and name=="linux_simple_number_v1")
        source=(wrong_ctype if name=="linux_ctype_v1" else wrong_simple) if wrong else row["source"]
        raw=native(comp,source)
        if not wrong:assert (sha(source),sha(raw))==(row["source_sha256"],row["object_sha256"]),name
        obj=d/(name+".o");obj.write_bytes(raw);objects.append(obj)
        ap=d/(name+".abi")
        run("objcopy","--dump-section",".hia.abi="+str(ap),str(obj),str(d/(name+"-abi-readback.o")))
        assert obj.read_bytes()==raw
        ab=ap.read_bytes();abi=abi_records(ab,struct.unpack_from("<Q",ab,16)[0])
        imports={};local={}
        for r in abi:
            sig=(r["parameters"],r["result"],r["effects"]);symbol=r["name"]
            if r["kind"]==2:
                assert symbol not in exports;exports[symbol]=(name,sig);local[symbol]=sig
            else:
                assert r["kind"]==1 and symbol not in imports;imports[symbol]=sig
        text=run("readelf","-Wr",str(obj)).decode()
        targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",text)
        assert len(targets)==len(re.findall(r"\bR_X86_64_\w+",text)) and set(targets)==set(imports)
        for target in targets:edges.append((name,target,imports[target]))
        records.append({"module":name,"source_sha256":sha(source),"object_sha256":sha(raw),
                        "object_bytes":len(raw),"exports":sorted(local),"imports":sorted(imports),"import_relocations":targets})
    for name,target,signature in edges:assert exports[target][1]==signature
    assert len(exports)==98 and len(edges)==72
    so=link(d,objects,"ordinary-lib-v6.so");so2=link(d,objects,"ordinary-lib-v6-replay.so")
    assert so.read_bytes()==so2.read_bytes()
    assert {line.split()[-1] for line in run("nm","-D","--defined-only",str(so)).decode().splitlines()}==set(exports)
    missing=[]
    if wrong_ctype is None and wrong_simple is None:
        for name in sorted({exports[symbol][0] for _,symbol,_ in edges}):
            r=subprocess.run(["ld","-shared","--no-undefined",*(str(obj) for obj in objects if obj.stem!=name),
                              "-o",str(d/"missing.so")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            assert r.returncode;missing.append(name)
    lib=C.CDLL(str(so));fns={}
    for name,(_,sig) in exports.items():
        params,result,effects=sig;assert result==1
        args=[]
        for p in params:
            if p in (6,7):args += [P,U]
            else:
                assert p==1;args.append(U)
        fn=getattr(lib,name);fn.argtypes=args;fn.restype=U;fns[name]=fn
    return fns,{"modules":records,"unique_exports":len(exports),"native_import_relocations":len(edges),
                "provider_edges":[{"consumer_module":n,"symbol":s,"provider_module":exports[s][0]} for n,s,_ in edges],
                "linked_sha256":sha(so.read_bytes()),"linked_bytes":so.stat().st_size,"linked_relocations":0,
                "duplicate_link_byte_identical":True,"missing_provider_modules_rejected":missing}

def coverage():
    raw=locked(helpers.ORIGINAL,helpers.ORIGINAL_SHA,helpers.ORIGINAL_BLOB)
    header=locked(helpers.HEADER,helpers.HEADER_SHA,helpers.HEADER_BLOB)
    items=list(re.finditer(r"^(?P<static>static )?(?:int |bool |void |char \*\*?)(?P<name>[A-Za-z_]\w*)\([^;{}]*?\)\s*\{",raw,re.M))
    regular=set(re.findall(r"^EXPORT_SYMBOL\((\w+)\);",raw,re.M))
    gpl=set(re.findall(r"^EXPORT_SYMBOL_GPL\((\w+)\);",raw,re.M))
    implemented={
        "string_get_size":"native_linux_string_get_size_v1",
        "skip_spaces":"native_linux_skip_spaces_v1","strim":"native_linux_strim_v1",
        "sysfs_streq":"native_linux_sysfs_streq_v1","strreplace":"native_linux_strreplace_v1",
        "memcpy_and_pad":"native_linux_memcpy_and_pad_v1","string_unescape":"native_linux_string_unescape_v1",
        "string_escape_mem":"native_linux_string_escape_mem_v1","match_string":"native_linux_match_string_v1",
        "__sysfs_match_string":"native_linux_sysfs_match_string_v1"}
    rows=[]
    for m in items:
        name=m["name"];static=bool(m["static"])
        if name in implemented:status="ordinary bounded native candidate";target=implemented[name]
        elif name.startswith("unescape_"):status="semantic private helper covered inside native string_unescape";target=implemented["string_unescape"]
        elif name.startswith("escape_"):status="semantic private helper covered inside native string_escape_mem";target=implemented["string_escape_mem"]
        else:status="HOLD unimplemented kernel/API semantics";target=None
        rows.append({"linux_function":name,"source_line":raw.count("\n",0,m.start())+1,"static":static,
                     "export_symbol":("EXPORT_SYMBOL_GPL" if name in gpl else "EXPORT_SYMBOL" if name in regular else None),
                     "status":status,"native_candidate":target,"production_adopted":False})
    assert len(rows)==34 and len(regular|gpl)==23 and sum(r["static"] for r in rows)==11
    assert len(implemented)==10
    assert sum(r["status"].startswith("semantic private") for r in rows)==10
    assert sum(r["status"].startswith("HOLD") for r in rows)==14
    inline_names=re.findall(r"^static inline (?:bool |int |void )([a-zA-Z_]\w*)\(",header,re.M)
    explicit={"string_is_terminated":"native_linux_string_is_terminated_v1","string_upper":"native_linux_string_upper_v1",
              "string_lower":"native_linux_string_lower_v1","string_unescape_inplace":"native_linux_string_unescape_inplace_v1",
              "string_unescape_any":"native_linux_string_unescape_any_v1","string_unescape_any_inplace":"native_linux_string_unescape_any_inplace_v1",
              "string_escape_mem_any_np":"native_linux_string_escape_mem_any_np_v1","string_escape_str":"native_linux_string_escape_str_v1",
              "string_escape_str_any_np":"native_linux_string_escape_str_any_np_v1"}
    inlines=[{"name":x,"native_candidate":explicit.get(x),"production_adopted":False,
              "status":"ordinary bounded native profile" if x in explicit else "HOLD no standalone native wrapper"}
             for x in inline_names]
    assert len(explicit)==9 and set(explicit)<=set(inline_names)
    return {"schema":"heptakernel.generic-string-helpers-ordinary-coverage.v3",
            "linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","source":"lib/string_helpers.c",
            "original_git_blob":helpers.ORIGINAL_BLOB,"original_sha256":helpers.ORIGINAL_SHA,
            "source_function_definitions":34,"global_export_symbols":23,"static_helpers":11,
            "global_functions_with_ordinary_candidate":10,"semantic_private_helpers_covered":10,
            "global_functions_unimplemented":13,"static_helpers_unimplemented":1,
            "explicit_header_inline_profiles":9,"ordinary_hia_exports":19,"production_symbols_replaced":0,
            "source_functions":rows,"header_inline_profiles":inlines,
            "full_linux_acceptance":"HOLD","scope":"ordinary bounded semantic candidates only, not production kernel migration"}

def helper_replay(fns,d):
    outcomes=[]
    name=lambda op:fns["native_linux_"+op+"_v1"]
    # The exact original independently retained valid result streams are
    # reproduced through the one linked v4 image.
    for label,module,operations,corpus,check,cb in (
        ("linux_string_helpers_v1",helpers,helpers.OPS,helpers.corpus,helpers.check,helpers.cbuild),
        ("linux_string_pad_case_v1",pad,pad.OPS,pad.corpus,pad.check,pad.cbuild)):
        sub=d/label;sub.mkdir();refs,_,_=cb(sub)
        local={op:name(op) for op in operations};counts={op:0 for op in operations};stream=hashlib.sha256()
        for row in corpus():
            rc,want=check(local,refs,*row);counts[row[0]]+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        old=PRIOR[label]
        assert counts==old["valid_rows_by_export"] and stream.hexdigest()==old["result_stream_sha256"]
        outcomes.append({"module":label,"valid_rows":sum(counts.values()),"counts":counts,
                         "original_c_comparisons":old["original_c_comparisons"],"result_stream_sha256":stream.hexdigest()})
    sub=d/"unescape";sub.mkdir();refs,_,_=unescape.cbuild(sub)
    local=(name("string_unescape"),name("string_unescape_inplace"));counts={"disjoint":0,"inplace":0};stream=hashlib.sha256()
    for row in unescape.corpus():
        rc,want=unescape.check(local,refs,*row);counts["inplace" if row[-1] else "disjoint"]+=1
        stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=PRIOR["linux_string_unescape_v1"]
    assert counts==old["valid_rows_by_profile"] and stream.hexdigest()==old["result_stream_sha256"]
    outcomes.append({"module":"linux_string_unescape_v1","valid_rows":sum(counts.values()),"counts":counts,
                     "original_c_comparisons":old["original_c_comparisons"],"result_stream_sha256":stream.hexdigest()})
    sub=d/"escape";sub.mkdir();refs,_,_=escape.cbuild(sub);stream=hashlib.sha256();count=truncated=0
    for row in escape.corpus():
        rc,want=escape.check(name("string_escape_mem"),refs,*row);count+=1;truncated+=int(rc>len(row[1]))
        stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=PRIOR["linux_string_escape_v1"]
    assert count==old["valid_rows"] and truncated==old["truncated_rows"] and stream.hexdigest()==old["result_stream_sha256"]
    outcomes.append({"module":"linux_string_escape_v1","valid_rows":count,"truncated_rows":truncated,
                     "original_c_comparisons":old["original_c_comparisons"],"result_stream_sha256":stream.hexdigest()})
    sub=d/"match";sub.mkdir();refs,_,_=match.cbuild(sub)
    local={op:name(op) for op in match.OPS};counts={op:0 for op in match.OPS};stream=hashlib.sha256()
    for row in match.corpus():
        rc=match.check(local,refs,*row);counts[row[0]]+=1;stream.update(struct.pack("<Q",rc))
    old=PRIOR["linux_string_match_v1"]
    assert counts==old["valid_rows_by_export"] and stream.hexdigest()==old["result_stream_sha256"]
    outcomes.append({"module":"linux_string_match_v1","valid_rows":sum(counts.values()),"counts":counts,
                     "original_c_comparisons":old["original_c_comparisons"],"result_stream_sha256":stream.hexdigest()})
    sub=d/"size";sub.mkdir();refs,_,_=size.cbuild(sub);stream=hashlib.sha256();count=truncated=zero=unknown=0
    for row in size.corpus():
        rc,want=size.check(name("string_get_size"),refs,*row)
        count+=1;truncated+=int(rc>=len(row[3]));zero+=int(len(row[3])==0)
        unknown+=int(b"UNK" in size.formatted(*row[:3]))
        stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((BASE/"report-get-size.json").read_text())
    assert (count,truncated,zero,unknown,stream.hexdigest())==(old["valid_rows"],old["truncation_rows"],old["zero_extent_rows"],old["unknown_unit_rows"],old["result_stream_sha256"])
    outcomes.append({"module":"linux_string_get_size_v1","valid_rows":count,"original_c_comparisons":count*len(refs),"truncation_rows":truncated,"zero_extent_rows":zero,"unknown_unit_rows":unknown,"result_stream_sha256":stream.hexdigest()})
    sub=d/"dump";sub.mkdir();refs,_,_=dump.cbuild(sub);stream=hashlib.sha256();count=zero=trunc=0
    for row in dump.corpus():
        rc,want=dump.check(name("hex_dump_to_buffer"),refs,*row);count+=1;zero+=int(len(row[4])==0)
        trunc+=int(rc>=len(row[4]));stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((ROOT/"validation/native-linux-hex-v1-20261224/report-hex-dump.json").read_text())
    assert (count,zero,trunc,stream.hexdigest())==(old["valid_rows"],old["zero_extent_rows"],old["truncated_rows"],old["result_stream_sha256"])
    outcomes.append({"module":"linux_hex_dump_buffer_v1","valid_rows":count,"original_c_comparisons":count*len(refs),"result_stream_sha256":stream.hexdigest()})
    sub=d/"any-unescape";sub.mkdir();refs,_,_=any_unescape.cbuild(sub);counts={"disjoint":0,"inplace":0};stream=hashlib.sha256()
    local=(name("string_unescape_any"),name("string_unescape_any_inplace"))
    for row in any_unescape.corpus():
        rc,want=any_unescape.check(local,refs,*row);counts["inplace" if row[-1] else "disjoint"]+=1;stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((BASE/"report-unescape-any.json").read_text());assert counts==old["valid_rows_by_profile"] and stream.hexdigest()==old["result_stream_sha256"]
    outcomes.append({"module":"linux_string_unescape_any_v1","valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":stream.hexdigest()})
    sub=d/"escape-wrappers";sub.mkdir();refs,_,_=esc_wrap.cbuild(sub)
    local={op:name(op) for op in esc_wrap.OPS};counts={op:0 for op in esc_wrap.OPS[1:]};streams={op:hashlib.sha256() for op in esc_wrap.OPS[1:]}
    for row in esc_wrap.corpus():
        op=row[0];rc,want=esc_wrap.check(local,refs,*row);counts[op]+=1;streams[op].update(struct.pack("<QQ",rc,len(want)));streams[op].update(want)
    old=json.loads((BASE/"report-escape-wrappers.json").read_text());assert counts==old["new_valid_rows_by_export"] and {k:v.hexdigest() for k,v in streams.items()}==old["new_result_stream_sha256"]
    outcomes.append({"module":"linux_string_escape_wrappers_v2_new","valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":{k:v.hexdigest() for k,v in streams.items()}})
    pp=ROOT/"validation/native-linux-parser-v1-20261224"
    sub=d/"mac";sub.mkdir();refs,_,_=mac.cbuild(sub);stream=hashlib.sha256();count=success=0
    for row in mac.corpus():
        rc,want=mac.check(name("mac_pton"),refs,*row);count+=1;success+=int(rc==1);stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((ROOT/"validation/native-linux-mac-pton-v1-20261224/report.json").read_text())
    assert (count,success,stream.hexdigest())==(old["valid_rows"],old["accepted_rows"],old["result_stream_sha256"])
    outcomes.append({"module":"linux_mac_pton_v1","valid_rows":count,"original_c_comparisons":count*len(refs),"result_stream_sha256":stream.hexdigest()})
    sub=d/"base64";sub.mkdir();refs,_,_=base64lib.cbuild(sub);local={op:name(op) for op in base64lib.OPS}
    counts={op:0 for op in local};streams={op:hashlib.sha256() for op in local};partial=bad=0
    for row in base64lib.corpus():
        op=row[0];rc,want,written=base64lib.check(local,refs,*row);counts[op]+=1;bad+=int(rc==MASK);partial+=int(rc==MASK and written>0)
        streams[op].update(struct.pack("<QQQ",rc,len(want),written));streams[op].update(want)
    old=json.loads((ROOT/"validation/native-linux-base64-v1-20261224/report.json").read_text())
    assert (counts,bad,partial,{k:v.hexdigest() for k,v in streams.items()})==(old["valid_rows_by_export"],old["c_rejected_rows"],old["c_rejected_after_partial_output_rows"],old["result_stream_sha256"])
    outcomes.append({"module":"linux_base64_v1","valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":{k:v.hexdigest() for k,v in streams.items()}})
    sub=d/"parser-basic";sub.mkdir();refs,_,_=parser.cbuild(sub);local={op:name(op) for op in parser.OPS}
    counts={op:0 for op in local};streams={op:hashlib.sha256() for op in local}
    for row in parser.wild_corpus():
        rc=parser.check_wild(local,refs,*row);counts[parser.OPS[0]]+=1;streams[parser.OPS[0]].update(struct.pack("<Q",rc))
    for row in parser.copy_corpus():
        rc,want=parser.check_copy(local,refs,*row);counts[parser.OPS[1]]+=1;streams[parser.OPS[1]].update(struct.pack("<QQ",rc,len(want)));streams[parser.OPS[1]].update(want)
    old=json.loads((pp/"report-basic.json").read_text());assert counts==old["valid_rows_by_export"] and {k:v.hexdigest() for k,v in streams.items()}==old["result_stream_sha256"]
    outcomes.append({"module":"linux_parser_basic_v1","valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":{k:v.hexdigest() for k,v in streams.items()}})
    sub=d/"token";sub.mkdir();refs,_,_=token.cbuild(sub);stream=hashlib.sha256();count=fallback=0
    for row in token.corpus():
        rc,want=token.check(name("match_token"),refs,*row);count+=1;fallback+=int(rc==(row[1][-1][0]&MASK) and want!=row[2]);stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((pp/"report-match-token-link-v2.json").read_text())
    assert (count,fallback,stream.hexdigest())==(old["valid_rows"],old["fallback_rows_with_partial_capture"],old["result_stream_sha256"])
    outcomes.append({"module":"linux_match_token_simple_link_v2","valid_rows":count,"original_c_comparisons":count*len(refs),"result_stream_sha256":stream.hexdigest()})
    sub=d/"unsigned";sub.mkdir();refs,_,_=unsigned.cbuild(sub);local={op:name(op) for op in unsigned.OPS}
    counts={op:0 for op in local};stream=hashlib.sha256()
    for row in unsigned.corpus():
        rc,want,ww=unsigned.check(local,refs,*row);counts[row[0]]+=1;stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+ww)
    old=json.loads((pp/"report-match-unsigned.json").read_text());assert counts==old["valid_rows_by_export"] and stream.hexdigest()==old["result_stream_sha256"]
    outcomes.append({"module":"linux_match_unsigned_v1","valid_rows":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":stream.hexdigest()})
    sub=d/"signed";sub.mkdir();refs,_,_=signed.cbuild(sub);local={op:name(op) for op in signed.OPS};local["simple_end"]=name("simple_number_end");local["simple_value"]=name("simple_number_value")
    scount=0;ss=hashlib.sha256();counts={op:0 for op in signed.OPS};stream=hashlib.sha256()
    for row in signed.simple_corpus():
        end,value=signed.check_simple(local,refs,*row);scount+=1;ss.update(struct.pack("<QQ",end,value))
    for row in signed.signed_corpus():
        rc,want,ww=signed.check_signed(local,refs,*row);counts[row[0]]+=1;stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+ww)
    old=json.loads((pp/"report-match-signed.json").read_text())
    assert (scount,ss.hexdigest(),counts,stream.hexdigest())==(old["simple_text_rows"],old["simple_result_stream_sha256"],old["wrapper_valid_rows_by_export"],old["wrapper_result_stream_sha256"])
    outcomes.append({"module":"linux_simple_number_v1+linux_match_signed_v1","valid_rows":2*scount+sum(counts.values()),"reference_rows":scount+sum(counts.values()),"original_c_comparisons":(scount+sum(counts.values()))*len(refs),"result_stream_sha256":{"simple":ss.hexdigest(),"wrappers":stream.hexdigest()}})
    sub=d/"strict-main";sub.mkdir();actual=strict.replay({op:name(op) for op in strict.OPS},sub)
    expected=json.loads((pp/"report-strict-provider-independent.json").read_text())["replay"]
    assert actual==expected
    outcomes.append({"module":"existing_main_kstrtoull_kstrto32","valid_rows":actual["native_calls"],"original_c_comparisons":actual["original_c_comparisons"],"adapter_only_rows":actual["adapter_only_rows"],"result_stream_sha256":actual["result_stream_sha256"]})
    return outcomes

def parser_coverage():
    raw=locked(parser.ORIGINAL,parser.ORIGINAL_SHA,parser.ORIGINAL_BLOB)
    header=locked(parser.HEADER,parser.HEADER_SHA,parser.HEADER_BLOB)
    defs=list(re.finditer(r"^(?P<static>static )?(?:int |bool |size_t |char \*)(?P<name>[A-Za-z_]\w*)\([^;{}]*?\)\s*\{",raw,re.M))
    global_syms=set(re.findall(r"^EXPORT_SYMBOL\((\w+)\);",raw,re.M))
    assert len(defs)==12 and len(global_syms)==9
    rows=[]
    private={"match_one":"native_linux_match_token_v1","match_number":"native_linux_match_int_v1/native_linux_match_octal_v1/native_linux_match_hex_v1","match_u64int":"native_linux_match_u64_v1"}
    for m in defs:
        n=m["name"];st=bool(m["static"])
        target=private.get(n) if st else (None if n=="match_strdup" else "native_linux_"+n+"_v1")
        rows.append({"linux_function":n,"static":st,"exported":n in global_syms,"source_line":raw.count("\n",0,m.start())+1,"native_candidate":target,
                     "status":"HOLD kernel allocation" if target is None else "ordinary private helper semantics" if st else "ordinary bounded native candidate","production_adopted":False})
    assert sum(r["native_candidate"] is not None and not r["static"] for r in rows)==8
    assert "MAX_OPT_ARGS = 3" in header
    return {"schema":"heptakernel.generic-parser-ordinary-coverage.v1","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "source":"lib/parser.c","original_git_blob":parser.ORIGINAL_BLOB,"original_sha256":parser.ORIGINAL_SHA,"source_definitions":12,
            "global_export_symbols":9,"global_ordinary_candidates":8,"private_helper_semantics_covered":3,
            "kernel_allocation_hold":1,"production_symbols_replaced":0,"full_linux_acceptance":"HOLD","source_functions":rows}

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    ap.add_argument("--write-manifests",action="store_true")
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    selected=roster()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=graph(comp,selected,d)
        cov=coverage()
        selection={"schema":"heptakernel.ordinary-linux-lib-graph.v6","full_linux_acceptance":"HOLD",
                   "production_kernel_dispatch":"HOLD","prior_selected_v2_manifest_sha256":sha(V2.read_bytes()),
                   "v1_v2_v3_v4_v5_historical_reports_retained":True,"prior_selected_v5_manifest_sha256":sha((ROOT/"compatibility/native-linux-ordinary-lib-graph-v5.json").read_bytes()),"existing_main_strict_provider_exports":3,"new_ordinary_exports":95,"mutually_exclusive_historical_token_module":"linux_match_token_v1","prior_selected_v3_manifest_sha256":sha((ROOT/"compatibility/native-linux-ordinary-lib-graph-v3.json").read_bytes()),"prior_selected_v4_manifest_sha256":sha((ROOT/"compatibility/native-linux-ordinary-lib-graph-v4.json").read_bytes()),"mutually_exclusive_historical_escape_module":"linux_string_escape_v1","selected_modules":build["modules"],
                   "unique_exports":build["unique_exports"],"native_import_relocations":build["native_import_relocations"],
                   "linked_sha256":build["linked_sha256"],"scope":"ordinary checked semantic candidate graph"}
        if args.write_manifests:
            assert json.loads(COVERAGE.read_text())==cov
            PARSER_COVERAGE.write_text(json.dumps(parser_coverage(),indent=2,sort_keys=True)+"\n")
            MANIFEST.write_text(json.dumps(selection,indent=2,sort_keys=True)+"\n")
        else:
            assert json.loads(COVERAGE.read_text())==cov and json.loads(PARSER_COVERAGE.read_text())==parser_coverage() and json.loads(MANIFEST.read_text())==selection
        string_names={sym for module in v2.STR["build"]["modules"] for sym in module["exports"]}
        string_fns={k:fns[k] for k in string_names}
        boundary=strings.graph_boundary(string_fns)
        sd=d/"string";sd.mkdir();sr=strings.graph_replay(string_fns,sd)
        assert sum(x["valid_rows"] for x in sr)==v2.STR["valid_rows"]
        assert sum(x["original_c_comparisons"] for x in sr)==v2.STR["original_c_comparisons"]
        name=lambda op:fns["native_linux_"+op+"_v1"]
        conv={op:name(op) for op in ("hex_to_bin","hex2bin","bin2hex","uuid_is_valid","uuid_parse","guid_parse")}
        hd=d/"hex";hd.mkdir();href,_,_=hexlib.cbuild(hd)
        ud=d/"uuid";ud.mkdir();uref,_,_=uuidlib.cbuild(ud)
        hr=conversion.replay_hex(conv,href);ur=conversion.replay_uuid(conv,uref)
        bd=d/"bcd";bd.mkdir();bref,_,_=bcd.cbuild(bd)
        cd=d/"ctype";cd.mkdir();cref,_,_=ctype.cbuild(cd)
        bf={op:name(op) for op in bcd.OPS};cf={op:name(op) for op in ctype.OPS}
        br=v2.bcd_replay(bf,bref);cr=v2.ctype_replay(cf,cref)
        old_calls=sum(x["valid_rows"] for x in sr)+hr["calls"]+ur["calls"]+br["calls"]+cr["calls"]
        old_c=sum(x["original_c_comparisons"] for x in sr)+hr["original_c_comparisons"]+ur["original_c_comparisons"]+br["original_c_comparisons"]+cr["original_c_comparisons"]
        assert old_calls==V2_PREVIOUS["native_calls_or_sequence_steps"] and old_c==V2_PREVIOUS["original_c_comparisons"]
        hd2=d/"helpers";hd2.mkdir();extra=helper_replay(fns,hd2)
        # Every newly introduced export receives an additional actual guard
        # boundary call in the linked image; selected prior export groups
        # receive their existing wide scalar/zero guard boundaries.
        g=Guard(b"",True);z=Guard(b"\0",True);w=WriteGuard(b"\0",True)
        cfg=Guard(escape.config(0,None),True);tab=Guard(struct.pack("<Q",0),True)
        try:
            p=g.base
            assert conv["hex_to_bin"](0)==MASK and conv["hex2bin"](p,0,p,0,0)==0 and conv["bin2hex"](p,0,p,0,0)==0
            assert conv["uuid_is_valid"](p,0)==INVALID and conv["uuid_parse"](p,0,p,0)==INVALID and conv["guid_parse"](p,0,p,0)==INVALID
            assert name("skip_spaces")(p,0)==INVALID and name("strim")(p,0)==INVALID
            assert name("sysfs_streq")(p,0,z.pointer,1)==INVALID and name("strreplace")(p,0,1,2)==INVALID
            assert name("memcpy_and_pad")(p,0,p,0,MASK,0)==0
            assert name("string_upper")(p,0,z.pointer,1)==INVALID and name("string_lower")(p,0,z.pointer,1)==INVALID
            assert name("string_is_terminated")(p,0,0)==0
            assert name("string_unescape")(w.pointer,1,z.pointer,1,1,0)==0
            assert name("string_unescape_inplace")(w.pointer,1,1,0)==0;w.check(w.data)
            assert name("string_escape_mem")(p,0,p,0,cfg.pointer,len(cfg.data))==0
            assert name("string_get_size")(p,0,0,0,0)==3
            assert name("hex_dump_to_buffer")(p,0,p,0,dump.shape(16,1),0)==MASK
            assert name("string_unescape_any")(w.pointer,1,z.pointer,1,0)==0
            assert name("string_unescape_any_inplace")(w.pointer,1)==0
            assert name("string_escape_str")(p,0,z.pointer,1,cfg.pointer,len(cfg.data))==0
            assert name("string_escape_mem_any_np")(p,0,p,0,p,0)==0
            assert name("string_escape_str_any_np")(p,0,z.pointer,1,p,0)==0
            assert name("mac_pton")(p,0,p,0)==INVALID
            assert name("base64_encode")(p,0,p,0,1,0)==0 and name("base64_decode")(p,0,p,0,1,0)==0
            assert name("match_wildcard")(z.pointer,1,z.pointer,1)==1 and name("match_strlcpy")(p,0,p,0)==0
            ini=struct.pack("<6Q",MASK,0,MASK,0,MASK,0);tg=Guard(token.pack_table([(-1,None)]),True);td=WriteGuard(ini,True)
            try:assert name("match_token")(td.pointer,48,z.pointer,1,tg.pointer,len(tg.data))==MASK;td.check(ini)
            finally:tg.close();td.close()
            assert name("simple_number_end")(z.pointer,1,0,0)==0
            value=WriteGuard(b"\x91"*8,True)
            try:assert name("simple_number_value")(z.pointer,1,0,0,value.pointer,8)==0;value.check(b"\0"*8)
            finally:value.close()
            for op in (*unsigned.OPS,*signed.OPS):
                wg=WriteGuard(b"\x91"*32,True)
                try:
                    assert name(op)(p,0,p,0,wg.pointer,32)==(-22)&MASK
                    wg.check(b"\0"+b"\x91"*23+(b"\0"*8 if op in signed.OPS else b"\x91"*8))
                finally:wg.close()
            zero=Guard(b"0\0",True)
            try:
                for op in strict.OPS:
                    width=8 if op=="kstrtoull" else 4;res=WriteGuard(b"\x91"*width,True)
                    try:assert name(op)(zero.pointer,2,10,res.pointer,width)==0;res.check(b"\0"*width)
                    finally:res.close()
            finally:zero.close()
            assert name("match_string")(tab.pointer,8,p,0,p,0)==match.EINVALID
            assert name("sysfs_match_string")(tab.pointer,8,p,0,p,0)==match.EINVALID
        finally:g.close();z.close();w.close();cfg.close();tab.close()
        assert bf["bcd2bin"](0x99)==99 and bf["bin2bcd"](99)==0x99 and bf["bcd_is_valid_u8"](0xff)==0
        table=ctype.data_table()
        for op in ctype.OPS:assert cf[op](65)==ctype.model(op,65,table)
        # One common changed provider, unchanged every other selected
        # native object. Mutate both 'A' uppercase/hex and 0xa0 space bits.
        original=next(r["source"] for r in selected if r["module"]=="linux_ctype_v1")
        wrong=original
        for k,mask in ((8,0x41<<8),(20,32)):
            word=int.from_bytes(table[k*8:k*8+8],"little")
            needle=f't{k}_{k+1}_word:u64 = const() {{"value":{word}}}'.encode()
            assert wrong.count(needle)==1
            wrong=wrong.replace(needle,f't{k}_{k+1}_word:u64 = const() {{"value":{word^mask}}}'.encode())
        nd=d/"wrong-ctype";nd.mkdir();mf,mb=graph(comp,selected,nd,wrong)
        expected={r["module"]:r["object_sha256"] for r in build["modules"]}
        changed={r["module"]:r["object_sha256"] for r in mb["modules"]}
        assert [n for n in expected if expected[n]!=changed[n]]==["linux_ctype_v1"]
        a=Guard(b"A\0",True);lower=Guard(b"a\0",True);empty=Guard(b"\0",True)
        uuidg=Guard(b"A1234567-89ab-cdef-0123-456789abcdef",True)
        space=Guard(b"\xa0a\0",True);trim=WriteGuard(b"a\xa0\0",True)
        dst=WriteGuard(b"\x91"*4,True);eg=Guard(b"A",True);ecfg=Guard(escape.config(16|8,None),True);edst=WriteGuard(b"\x91"*4,True);ddst=WriteGuard(b"\x91"*52,True);mg=Guard(b"AA:11:22:33:44:55",True);mout=WriteGuard(b"\x91"*6,True)
        try:
            assert mf["native_linux_strncasecmp_v1"](a.pointer,2,lower.pointer,2,1)==(-32)&MASK
            assert name("strncasecmp")(a.pointer,2,lower.pointer,2,1)==0
            assert mf["native_linux_strcasecmp_v1"](empty.pointer,1,a.pointer,2)==(-65)&MASK
            assert name("strcasecmp")(empty.pointer,1,a.pointer,2)==(-97)&MASK
            assert mf["native_linux_uuid_is_valid_v1"](uuidg.pointer,36)==0 and name("uuid_is_valid")(uuidg.pointer,36)==1
            assert mf["native_linux_skip_spaces_v1"](space.pointer,3)==0 and name("skip_spaces")(space.pointer,3)==1
            assert mf["native_linux_strim_v1"](trim.pointer,3)==0 and C.string_at(trim.pointer,3)==trim.data;trim.check(trim.data)
            assert mf["native_linux_string_lower_v1"](dst.pointer,4,a.pointer,2)==0
            dst.check(b"A\0\x91\x91")
            assert mf["native_linux_string_escape_mem_v1"](edst.pointer,4,eg.pointer,1,ecfg.pointer,len(ecfg.data))==4
            edst.check(b"\\101")
            assert mf["native_linux_hex_dump_to_buffer_v1"](ddst.pointer,52,eg.pointer,1,dump.shape(16,1),1)==50
            ddst.check(b"41"+b" "*47+b".\0\x91")
            assert mf["native_linux_mac_pton_v1"](mg.pointer,17,mout.pointer,6)==0;mout.check(mout.data)
        finally:
            for obj in (a,lower,empty,uuidg,space,trim,dst,eg,ecfg,edst,ddst,mg,mout):obj.close()
        # Same selected whole graph with two source-level mutations in
        # only the shared permissive numeric provider; both consumers
        # detect different original errors and all other modules remain.
        simple_source=signed.SIMPLE.read_bytes()
        minus=b's_skip:bool = bool.and(s_signed,s_neg)';sat=b'a_max:u64 = const() {"value":18446744073709551615}'
        assert simple_source.count(minus)==1 and simple_source.count(sat)==1
        wrongsimple=simple_source.replace(minus,b's_skip:bool = const() {"value":false}').replace(sat,b'a_max:u64 = const() {"value":18446744073709551614}')
        ns=d/"wrong-simple";ns.mkdir();sf,sb=graph(comp,selected,ns,wrong_simple=wrongsimple)
        schanged={r["module"]:r["object_sha256"] for r in sb["modules"]}
        assert [n for n in expected if expected[n]!=schanged[n]]==["linux_simple_number_v1"]
        ini=struct.pack("<6Q",MASK,0,MASK,0,MASK,0);tg=Guard(token.pack_table([(7,b"%d\0"),(-1,None)]),True);sg=Guard(b"-\0",True)
        td=WriteGuard(ini,True)
        try:assert sf["native_linux_match_token_v1"](td.pointer,48,sg.pointer,2,tg.pointer,len(tg.data))==MASK;td.check(struct.pack("<6Q",0,0,MASK,0,MASK,0))
        finally:tg.close();sg.close();td.close()
        sg=Guard(b"18446744073709551616",True);out=WriteGuard(b"\x91"*4,True);ws=WriteGuard(b"\x83"*32,True)
        try:
            assert sf["native_linux_match_int_v1"](sg.pointer,len(sg.data),out.pointer,4,ws.pointer,32)==0
            out.check(b"\xfe\xff\xff\xff");ws.check(sg.data+b"\0"+b"\x83"*3+b"\xfe"+b"\xff"*7)
        finally:sg.close();out.close();ws.close()
        total=old_calls+sum(x["valid_rows"] for x in extra)
        total_c=old_c+sum(x["original_c_comparisons"] for x in extra)
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"ordinary consolidated native library graph with checked string helpers",
                "compiler_sha256":COMPILER_SHA,"manifest_sha256":sha(MANIFEST.read_bytes()),"coverage_sha256":sha(COVERAGE.read_bytes()),"parser_coverage_sha256":sha(PARSER_COVERAGE.read_bytes()),"existing_main_strict_exports":3,"new_ordinary_exports":95,
                "build":build,"string_suite_replays":sr,"hex_replay":hr,"uuid_replay":ur,"bcd_replay":br,"ctype_replay":cr,
                "string_helpers_replays":extra,"native_calls_or_sequence_steps":total,"original_c_comparisons":total_c,
                "all_prior_result_streams_identical":True,"boundary_exports":len(boundary)+6+len(bcd.OPS)+len(ctype.OPS)+36,
                "common_wrong_ctype_provider_detected_across_eight_consumer_modules":True,"common_wrong_permissive_numeric_provider_detected_by_two_consumers":True,"wrong_simple_provider_object_sha256":schanged["linux_simple_number_v1"],"unchanged_objects_in_wrong_simple_graph":34,
                "unchanged_objects_in_wrong_provider_graph":34,"wrong_ctype_provider_object_sha256":changed["linux_ctype_v1"],
                "production_symbols_replaced":0,"production_kernel_dispatch":"HOLD"}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","modules":len(build["modules"]),"exports":build["unique_exports"],
             "relocations":build["native_import_relocations"],"native_calls_or_sequence_steps":total,"original_c_comparisons":total_c,
             "linked_sha256":build["linked_sha256"],"all_prior_result_streams_identical":True},sort_keys=True))

if __name__=="__main__":
    main()
