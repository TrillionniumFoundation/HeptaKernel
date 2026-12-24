#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary original string_get_size selected same-ABI numeric providers."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_string_get_size_native_v1 as size
import linux_num_to_str_native_v1 as decimal
import argparse,hashlib,json,re,struct,tempfile
from pathlib import Path
assert __debug__
SRC=ROOT/"src/linux_string_get_size_decimal_link_v2.hepta"
def hbuild(comp,d,wrong=False):
    lock=json.loads((ROOT/"compatibility/native-linux-num-to-str-v1-linux-source-lock.json").read_text());pins={r["module"]:r for r in lock["native_modules"]}
    src=SRC.read_bytes();rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]
    for p in (decimal.SRC,decimal.PROVIDER):rows.append(dict(pins[p.stem],source=p.read_bytes()))
    provider=decimal.SRC.read_bytes();needle=b'b_ascii:u64 = const() {"value":48}';assert provider.count(needle)==1
    return build_graph(comp,rows,d,5,4,{decimal.SRC.stem:provider.replace(needle,b'b_ascii:u64 = const() {"value":49}')} if wrong else None)
def main():
    p=argparse.ArgumentParser();p.add_argument("compiler",type=Path);p.add_argument("output",type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cd=d/"c";cd.mkdir();gd=d/"g";gd.mkdir();refs,creport,csha=size.cbuild(cd);f,hreport=hbuild(comp,gd)
        fn=f["native_linux_string_get_size_v1"];count=truncated=zero=unknown=complete_integer_room=partial_integer_room=0;stream=hashlib.sha256()
        for row in size.corpus():
            rc,want=size.check(fn,refs,*row);count+=1;truncated+=int(rc>=len(row[3]));zero+=int(len(row[3])==0);text=size.formatted(*row[:3]);unknown+=int(b"UNK" in text)
            digits=len(re.match(rb"[0-9]+",text).group());complete_integer_room+=len(row[3])>digits;partial_integer_room+=len(row[3])<=digits
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        old=json.loads((ROOT/"validation/native-linux-string-helpers-v1-20261224/report-get-size.json").read_text())
        assert (count,truncated,zero,unknown,stream.hexdigest())==(old["valid_rows"],old["truncation_rows"],old["zero_extent_rows"],old["unknown_unit_rows"],old["result_stream_sha256"])
        z=WriteGuard(b"\x91"*65537,True)
        try:assert fn(z.pointer,len(z.data),MASK,MASK,0)==INVALID;z.check(z.data)
        finally:z.close()
        # Observe same actual shared renderer exports in the selected graph.
        z=WriteGuard(b"\x91"*5,True)
        try:
            assert f["native_linux_num_to_str_v1"](z.pointer,5,42,4,4)==4;z.check(b"  42\x91")
            assert f["native_linux_num_to_str_at_v1"](z.pointer,5,2,17,2)==2;z.check(b"  17\x91")
            assert f["native_linux_div_u64_scalar_v1"](123,10)==12 and f["native_linux_div_u64_remainder_scalar_v1"](123,10)==3
        finally:z.close()
        # Wrong complete integer renderer must diverge when there is room,
        # while the original per-byte truncation remains correct with no
        # complete field room, on the actual unchanged size caller object.
        md=d/"wrong";md.mkdir();mf,mreport=hbuild(comp,md,True);func=mf["native_linux_string_get_size_v1"]
        z=WriteGuard(b"\x91"*16,True);short=WriteGuard(b"\x91"*2,True)
        try:
            assert func(z.pointer,16,123,1,0)==5;z.check(b"234 B\0"+b"\x91"*10)
            assert func(short.pointer,2,123,1,0)==5;short.check(b"1\0")
            assert size.formatted(123,1,0)==b"123 B"
        finally:z.close();short.close()
        good={r["module"]:r["object_sha256"] for r in hreport["modules"]};bad={r["module"]:r["object_sha256"] for r in mreport["modules"]};assert [n for n in good if good[n]!=bad[n]]==[decimal.SRC.stem]
    report={"status":"PASS","scope":"ordinary same-ABI string_get_size exact historical corpus through shared decimal and quotient; original truncated bytes unchanged","compiler_sha256":COMPILER_SHA,"source_sha256":sha(SRC.read_bytes()),"historical_result_stream_sha256":stream.hexdigest(),"all_historical_result_bytes_identical":True,"valid_rows":count,"original_c_comparisons":count*len(refs),"truncation_rows":truncated,"zero_extent_rows":zero,"unknown_unit_rows":unknown,"complete_integer_room_model_rows":complete_integer_room,"partial_integer_room_model_rows":partial_integer_room,"shared_other_exports_boundary_calls":4,"original_builds":creport,"original_tu_sha256":csha,"graph":hreport,"compiled_wrong_shared_decimal_complete_path":{"diverged_complete":"234 B","preserved_truncated_prefix":"1","unchanged_other_objects":2,"wrong_graph_sha256":mreport["linked_sha256"]},"production_symbols_replaced":0,"full_linux":"HOLD"}
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:report[k] for k in ("valid_rows","original_c_comparisons","complete_integer_room_model_rows","partial_integer_room_model_rows")}))
if __name__=="__main__":main()
