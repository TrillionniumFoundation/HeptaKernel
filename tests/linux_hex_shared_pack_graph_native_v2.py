#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One ordinary shared nibble/pack provider replaces three private duplicates."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v1 import build_graph
import linux_hex_native_v1 as hexlib
import linux_hex_uuid_graph_native_v1 as conversion
import linux_hex_dump_buffer_native_v1 as dump
import linux_hex_nibble_pack_native_v1 as pack
import linux_string_escape_native_v1 as escape
import linux_string_escape_wrappers_native_v2 as wraps
import argparse,hashlib,json,struct,tempfile
from pathlib import Path
COMPILER_SHA=hexlib.COMPILER_SHA
MANIFEST=ROOT/"compatibility/native-linux-hex-shared-pack-v2.json"
OLD_HEX=ROOT/"validation/native-linux-hex-v1-20261224"
OLD_ESCAPE=ROOT/"validation/native-linux-string-helpers-v1-20261224"
VARIANTS={"linux_hex_buffer_pack_link_v2":"linux_hex_buffer_v1",
          "linux_hex_dump_buffer_link_v2":"linux_hex_dump_buffer_v1",
          "linux_string_escape_wrappers_hex_link_v3":"linux_string_escape_wrappers_v2"}
assert __debug__

def roster(comp):
    old=json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v5.json").read_text())
    pins={r["module"]:r for r in old["selected_modules"]}
    names=("linux_hex_digit_v1","linux_string_cstr_v1","linux_ctype_v1")
    rows=[]
    for n in names:
        source=(ROOT/"src"/(n+".hepta")).read_bytes();r=pins[n]
        rows.append({"module":n,"source":source,"source_sha256":r["source_sha256"],"object_sha256":r["object_sha256"]})
    for n,hist in VARIANTS.items():
        source=(ROOT/"src"/(n+".hepta")).read_bytes()
        raw=native(comp,source)
        rows.append({"module":n,"source":source,"source_sha256":sha(source),"object_sha256":sha(raw),"historical_module":hist,"historical_source_sha256":pins[hist]["source_sha256"]})
    p=json.loads((OLD_HEX/"report-hex-pack.json").read_text())
    rows.append({"module":"linux_hex_nibble_pack_v1","source":pack.SOURCE.read_bytes(),"source_sha256":p["source_sha256"],"object_sha256":p["build"]["object_sha256"]})
    assert len(rows)==7
    return rows

def replay(fns,d):
    name=lambda op:fns["native_linux_"+op+"_v1"]
    hd=d/"hex";hd.mkdir();refs,_,_=hexlib.cbuild(hd)
    hr=conversion.replay_hex({op:name(op) for op in ("hex_to_bin","hex2bin","bin2hex")},refs)
    dd=d/"dump";dd.mkdir();refs,_,_=dump.cbuild(dd);stream=hashlib.sha256();count=zero=trunc=0
    for row in dump.corpus():
        rc,want=dump.check(name("hex_dump_to_buffer"),refs,*row);count+=1;zero+=int(len(row[4])==0);trunc+=int(rc>=len(row[4]))
        stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((OLD_HEX/"report-hex-dump.json").read_text())
    assert (count,zero,trunc,stream.hexdigest())==(old["valid_rows"],old["zero_extent_rows"],old["truncated_rows"],old["result_stream_sha256"])
    dr={"calls":count,"original_c_comparisons":count*len(refs),"result_stream_sha256":stream.hexdigest()}
    pd=d/"pack";pd.mkdir();refs,_,_=pack.cbuild(pd);local={op:name(op) for op in pack.OPS};counts={op:0 for op in local};stream=hashlib.sha256()
    for row in pack.corpus():
        rc,want=pack.check(local,refs,*row);counts[row[0]]+=1;stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((OLD_HEX/"report-hex-pack.json").read_text());assert counts==old["valid_rows_by_export"] and stream.hexdigest()==old["result_stream_sha256"]
    pr={"calls":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":stream.hexdigest()}
    ed=d/"escape";ed.mkdir();refs,_,_=wraps.cbuild(ed);local={op:name(op) for op in wraps.OPS};stream=hashlib.sha256();count=trunc=0
    for row in escape.corpus():
        rc,want=escape.check(local[wraps.OPS[0]],[r[wraps.OPS[0]] for r in refs],*row)
        count+=1;trunc+=int(rc>len(row[1]));stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((OLD_ESCAPE/"report-escape-wrappers.json").read_text())
    assert (count,trunc,stream.hexdigest())==(old["old_valid_rows"],old["old_truncated_rows"],old["old_result_stream_sha256"])
    er={"calls":count,"original_c_comparisons":count*len(refs),"result_stream_sha256":stream.hexdigest()}
    counts={op:0 for op in wraps.OPS[1:]};streams={op:hashlib.sha256() for op in counts}
    for row in wraps.corpus():
        op=row[0];rc,want=wraps.check(local,refs,*row);counts[op]+=1;streams[op].update(struct.pack("<QQ",rc,len(want)));streams[op].update(want)
    assert counts==old["new_valid_rows_by_export"] and {k:v.hexdigest() for k,v in streams.items()}==old["new_result_stream_sha256"]
    wr={"calls":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":{k:v.hexdigest() for k,v in streams.items()}}
    return {"hex":hr,"dump":dr,"pack":pr,"escape_historical":er,"escape_wrappers":wr}

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    ap.add_argument("--write-manifest",action="store_true")
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    rows=roster(comp)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=build_graph(comp,rows,d,34,15)
        manifest={"schema":"heptakernel.ordinary-hex-shared-pack-graph.v2","scope":"ordinary shared nibble/pack provider, selected ABI-compatible variants",
            "mutually_exclusive_historical_variants":VARIANTS,"selected_modules":build["modules"],
            "linked_sha256":build["linked_sha256"],"exports":build["unique_exports"],"import_relocations":build["native_import_relocations"],"full_linux_acceptance":"HOLD"}
        if args.write_manifest:MANIFEST.write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
        else:assert json.loads(MANIFEST.read_text())==manifest
        actual=replay(fns,d)
        dead=Guard(b"",True);one=Guard(b"\xab",True);small=WriteGuard(b"\x91",True)
        try:
            assert fns["native_linux_bin2hex_v1"](small.pointer,1,one.pointer,1,1)==INVALID;small.check(small.data)
            assert fns["native_linux_hex_dump_to_buffer_v1"](dead.base,0,dead.base,32,dump.shape(32,1),1)==129
            assert fns["native_linux_hex_dump_to_buffer_v1"](small.pointer,1,dead.base,32,dump.shape(32,1),1)==129;small.check(b"\0")
            assert fns["native_linux_string_escape_mem_v1"](small.pointer,1,dead.base,65537,dead.base,8)==INVALID;small.check(b"\0")
            assert fns["native_linux_string_escape_mem_v1"](dead.base,262145,dead.base,0,dead.base,8)==INVALID
        finally:dead.close();one.close();small.close()
        # Mutate only the common lower-nibble base; all six other native
        # object bytes unchanged and three actual consumer modules diverge.
        p=pack.SOURCE.read_bytes();needle=b'lower:u64 = const() {"value":87}';assert p.count(needle)==1
        md=d/"wrong-pack";md.mkdir();mf,mb=build_graph(comp,rows,md,34,15,{"linux_hex_nibble_pack_v1":p.replace(needle,b'lower:u64 = const() {"value":88}')})
        expected={r["module"]:r["object_sha256"] for r in build["modules"]};changed={r["module"]:r["object_sha256"] for r in mb["modules"]}
        assert [n for n in expected if expected[n]!=changed[n]]==["linux_hex_nibble_pack_v1"]
        g=Guard(b"\xab",True);b=WriteGuard(b"\x91"*2,True);h=WriteGuard(b"\x91"*3,True);e=WriteGuard(b"\x91"*4,True);cfg=Guard(escape.config(32,None),True)
        try:
            assert mf["native_linux_bin2hex_v1"](b.pointer,2,g.pointer,1,1)==2;b.check(b"bc")
            assert mf["native_linux_hex_dump_to_buffer_v1"](h.pointer,3,g.pointer,1,dump.shape(16,1),0)==2;h.check(b"bc\0")
            assert mf["native_linux_string_escape_mem_v1"](e.pointer,4,g.pointer,1,cfg.pointer,len(cfg.data))==4;e.check(b"\\xbc")
            assert hexlib.enc_model(g.data,b.data,1)[1]==b"ab"
            assert dump.model(g.data,16,1,False,h.data)[1]==b"ab\0"
            assert escape.model(g.data,e.data,32,None)[1]==b"\\xab"
        finally:g.close();b.close();h.close();e.close();cfg.close()
        total=sum(x["calls"] for x in actual.values());total_c=sum(x["original_c_comparisons"] for x in actual.values())
        report={"status":"PASS","scope":"ordinary shared native hex nibble/pack through three actual consumers","full_linux_acceptance":"HOLD",
                "compiler_sha256":COMPILER_SHA,"manifest_sha256":sha(MANIFEST.read_bytes()),"build":build,"replays":actual,
                "all_prior_result_streams_identical":True,"native_calls":total,"original_c_comparisons":total_c,
                "old_boundary_controls":5,"compiled_wrong_pack_detected_across_three_consumer_modules":True,
                "unchanged_objects_in_wrong_provider_graph":6,"wrong_pack_object_sha256":changed["linux_hex_nibble_pack_v1"],
                "production_symbols_replaced":0}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","native_calls":total,"original_c_comparisons":total_c,"exports":build["unique_exports"]}))
if __name__=="__main__":main()
