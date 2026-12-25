#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary numeric call graph using shared pinned radix determination."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,ROOT,COMPILER_SHA
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v2 import build_graph
from linux_string_move_native_v1 import native
import linux_match_signed_native_v1 as signed
import linux_match_token_native_v1 as token
import linux_cmdline_values_native_v1 as cmd
import linux_get_options_values_native_v1 as opts
import argparse,json,hashlib,struct,tempfile
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_simple_number_radix_link_v2.hepta"
HELPER=ROOT/"src/linux_parse_integer_helpers_v1.hepta"
PARSER=ROOT/"validation/native-linux-parser-v1-20261224"
TEXT=ROOT/"validation/native-linux-cmdline-values-v1-20261224"
def load(p):return json.loads(p.read_text())
def graph(comp,d,mutated=False):
    pins={r["module"]:r for r in load(ROOT/"compatibility/native-linux-ordinary-lib-graph-v7.json")["selected_modules"]}
    names=("linux_hex_digit_v1","linux_string_cstr_v1","linux_match_signed_v1","linux_match_token_simple_link_v2","linux_parser_basic_v1","linux_string_write_v1")
    rows=[dict(pins[n],source=(ROOT/"src"/(n+".hepta")).read_bytes()) for n in names]
    for n,file in (("linux_cmdline_values_v1","report.json"),("linux_get_options_values_v1","report-get-options.json")):
        r=next(r for r in load(TEXT/file)["build"]["modules"] if r["module"]==n)
        rows.append(dict(r,source=(ROOT/"src"/(n+".hepta")).read_bytes()))
    lock=load(ROOT/"compatibility/native-linux-parse-integer-helpers-v1-linux-source-lock.json")
    r=next(r for r in lock["native_modules"] if r["module"]==HELPER.stem)
    rows.append(dict(r,source=HELPER.read_bytes()))
    source=SRC.read_bytes();rows.append(dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))))
    old=HELPER.read_bytes();needle=b'f_ten:u64 = const() {"value":10}';assert old.count(needle)==1
    m={HELPER.stem:old.replace(needle,b'f_ten:u64 = const() {"value":8}')} if mutated else None
    return build_graph(comp,rows,d,24,18,m)
def replay(f,d):
    outcomes=[];name=lambda x:f["native_linux_"+x+"_v1"]
    p=d/"signed";p.mkdir();refs,_,_=signed.cbuild(p)
    local={op:name(op) for op in signed.OPS};local["simple_end"]=name("simple_number_end");local["simple_value"]=name("simple_number_value")
    count=0;sstream=hashlib.sha256();wstream=hashlib.sha256();counts={op:0 for op in signed.OPS}
    for row in signed.simple_corpus():
        off,val=signed.check_simple(local,refs,*row);count+=1;sstream.update(struct.pack("<QQ",off,val))
    for row in signed.signed_corpus():
        rc,want,ww=signed.check_signed(local,refs,*row);counts[row[0]]+=1;wstream.update(struct.pack("<QQ",rc,len(want)));wstream.update(want+ww)
    old=load(PARSER/"report-match-signed.json")
    assert (count,sstream.hexdigest(),counts,wstream.hexdigest())==(old["simple_text_rows"],old["simple_result_stream_sha256"],old["wrapper_valid_rows_by_export"],old["wrapper_result_stream_sha256"])
    outcomes.append(dict(module="simple+match_signed",native_calls=2*count+sum(counts.values()),original_c_comparisons=3*(count+sum(counts.values())),streams=[sstream.hexdigest(),wstream.hexdigest()]))
    p=d/"token";p.mkdir();refs,_,_=token.cbuild(p);stream=hashlib.sha256();count=fallback=0
    for row in token.corpus():
        rc,want=token.check(name("match_token"),refs,*row);count+=1;fallback+=int(rc==(row[1][-1][0]&MASK) and want!=row[2]);stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=load(PARSER/"report-match-token-link-v2.json")
    assert (count,fallback,stream.hexdigest())==(old["valid_rows"],old["fallback_rows_with_partial_capture"],old["result_stream_sha256"])
    outcomes.append(dict(module="match_token",native_calls=count,original_c_comparisons=3*count,stream=stream.hexdigest()))
    p=d/"cmd";p.mkdir();refs,_,_=cmd.cbuild(p);local={op:name(op) for op in cmd.OPS};counts={op:0 for op in local};stream=hashlib.sha256();states=[0]*4;optional=0
    for row in cmd.mem_corpus():
        off,want=cmd.check_mem(local,refs,*row);counts["memparse"]+=1;stream.update(struct.pack("<QQ",off,len(want)));stream.update(want)
    for row in cmd.get_corpus():
        rc,want,ww=cmd.check_get(local,refs,*row);counts["get_option"]+=1;states[rc&3]+=1;optional+=int(not row[1]);stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+ww)
    old=load(TEXT/"report.json");assert (counts,states,optional,stream.hexdigest())==(old["valid_rows_by_export"],old["get_option_return_counts"],old["get_option_optional_value_rows"],old["result_stream_sha256"])
    outcomes.append(dict(module="cmdline_values",native_calls=sum(counts.values()),original_c_comparisons=3*(2*counts["memparse"]+counts["get_option"]),stream=stream.hexdigest()))
    p=d/"opts";p.mkdir();refs,_,_=opts.cbuild(p);count=validate=0;stream=hashlib.sha256()
    for row in opts.corpus():
        off,want,ww=opts.check(name("get_options"),refs,*row);count+=1;validate+=int(opts.signed32(row[1])==0);stream.update(struct.pack("<QQ",off,len(want)));stream.update(want+ww)
    old=load(TEXT/"report-get-options.json");assert (count,validate,stream.hexdigest())==(old["valid_rows"],old["validate_mode_rows"],old["result_stream_sha256"])
    outcomes.append(dict(module="get_options",native_calls=count,original_c_comparisons=3*count,stream=stream.hexdigest()))
    return outcomes
def control(f,wrong):
    name=lambda x:f["native_linux_"+x+"_v1"];g=Guard(b"9\0",True)
    old=b"\x91"*8;cfg=Guard(opts.pack(g.data,2),True);table=Guard(token.pack_table([(7,b"%d\0"),(-1,None)]),True)
    b=WriteGuard(old,True);ws=WriteGuard(b"\x83"*32,True);cap=WriteGuard(struct.pack("<6Q",MASK,0,MASK,0,MASK,0),True);scratch=WriteGuard(b"\x83"*8,True);out=WriteGuard(b"\x91"*4,True);arr=WriteGuard(old,True)
    try:
        end=0 if wrong else 1;val=0 if wrong else 9
        assert name("simple_number_end")(g.pointer,2,0,0)==end
        assert name("simple_number_value")(g.pointer,2,0,0,b.pointer,8)==end;b.check(val.to_bytes(8,"little"))
        assert name("match_token")(cap.pointer,48,g.pointer,2,table.pointer,len(table.data))==(MASK if wrong else 7);cap.check(struct.pack("<6Q",0,end,MASK,0,MASK,0))
        assert name("match_int")(g.pointer,1,out.pointer,4,ws.pointer,32)==((-22)&MASK if wrong else 0)
        out.check(out.data if wrong else struct.pack("<I",9));ws.check(b"9\0"+b"\x83"*22+val.to_bytes(8,"little"))
        assert name("memparse")(g.pointer,2,b.pointer,8)==end;b.check(val.to_bytes(8,"little"))
        assert name("get_option")(g.pointer,2,out.pointer,4,scratch.pointer,8)==(0 if wrong else 5)
        out.check(struct.pack("<I",val));scratch.check(val.to_bytes(8,"little"))
        assert name("get_options")(cfg.pointer,len(cfg.data),arr.pointer,8,scratch.pointer,8)==end
        arr.check(struct.pack("<II",end,val));scratch.check(val.to_bytes(8,"little"))
    finally:
        for x in (g,cfg,table,b,ws,cap,scratch,out,arr):x.close()
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);gd=d/"good";gd.mkdir();f,b=graph(comp,gd);r=replay(f,d);control(f,False)
        md=d/"wrong";md.mkdir();mf,mb=graph(comp,md,True);control(mf,True)
        good={x["module"]:x["object_sha256"] for x in b["modules"]};bad={x["module"]:x["object_sha256"] for x in mb["modules"]};assert [n for n in good if good[n]!=bad[n]]==[HELPER.stem]
        report={"status":"PASS","full_linux":"HOLD","production_replacements":0,"compiler_sha256":COMPILER_SHA,"selected_historical_variant_excluded":"linux_simple_number_v1","graph":b,"replays":r,"native_calls":sum(x["native_calls"] for x in r),"original_c_comparisons":sum(x["original_c_comparisons"] for x in r),"all_historical_streams_equal":True,"compiled_wrong_radix_provider_diverges_seven_native_calls_across_five_consumer_modules":True,"wrong_provider_object_sha256":bad[HELPER.stem],"unchanged_other_modules":9,"scope":"ordinary caller text/offset/value only"}
        a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("native_calls","original_c_comparisons","status")}))
if __name__=="__main__":main()
