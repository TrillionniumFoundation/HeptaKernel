#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact shared int_pow provider dependency for ordinary scaled decimal."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v2 import build_graph
import linux_kstrtodec64_native_v1 as old
import argparse,hashlib,json,struct,tempfile,subprocess
from pathlib import Path
SOURCE=ROOT/"src/linux_kstrtodec64_pow_link_v2.hepta"
POW=ROOT/"src/linux_int_pow_v1.hepta"
POW_SHA="56efe57c674f298b50b995c76479d12a1f8eedbd3a509b45e5ab90e0aa390c46"
POW_BLOB="b8a97610c723f7e6e5aaf26137be15cdfa1606c3"
POW_OBJ="fc8174c2bcf3eae18119ac58959d2dcc6c7dfa57bc33a2a0ae3edc4b477a7d4d"
COMPILER_SHA=old.COMPILER_SHA
DEPENDENCY=ROOT/"compatibility/native-linux-kstrtodec64-pow-link-v2.json"
assert __debug__

def roster(comp):
    prev=json.loads((ROOT/"compatibility/native-linux-ordinary-lib-graph-v7.json").read_text())
    pins={r["module"]:r for r in prev["selected_modules"]};rows=[]
    for n in ("linux_string_cstr_v1","linux_ctype_v1"):
        p=pins[n];source=(ROOT/"src"/(n+".hepta")).read_bytes()
        rows.append({"module":n,"source":source,"source_sha256":p["source_sha256"],"object_sha256":p["object_sha256"]})
    src=POW.read_bytes()
    assert sha(src)==POW_SHA and hashlib.sha1(b"blob "+str(len(src)).encode()+b"\0"+src).hexdigest()==POW_BLOB
    assert sha(native(comp,src))==POW_OBJ
    rows.append({"module":"linux_int_pow_v1","source":src,"source_sha256":POW_SHA,"object_sha256":POW_OBJ})
    src=SOURCE.read_bytes()
    rows.append({"module":"linux_kstrtodec64_pow_link_v2","source":src,"source_sha256":sha(src),"object_sha256":sha(native(comp,src))})
    return rows

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    ap.add_argument("--write-manifest",action="store_true")
    args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    rows=roster(comp)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=build_graph(comp,rows,d,26,5)
        previous=json.loads((ROOT/"validation/native-linux-kstrtodec64-v1-20261224/report.json").read_text())
        manifest={"schema":"heptakernel.ordinary-scaled-decimal-pow-link.v2","full_linux_acceptance":"HOLD",
            "historical_module":"linux_kstrtodec64_v1","historical_source_sha256":previous["source_sha256"],
            "cross_pr_dependency":{"repository":"TrillionniumFoundation/HeptaKernel","pull_request":442,
                "exact_commit":"29d1a323c13ef8ac655569e2314e2f994eb230e1","source_path":"src/linux_int_pow_v1.hepta",
                "source_blob":POW_BLOB,"source_sha256":POW_SHA,"object_sha256":POW_OBJ,"compiler_sha256":COMPILER_SHA,
                "source_lock_blob":"29a1fcdb0884d892116c9dfde33e778b3b8530f6",
                "abi_blob":"c01d94150faa28908190455f14dae28ea637fdd5","receipt_blob":"b9b828dbe517805cc1306e1bcb5f7c28cd3625c6",
                "new_implementation_on_this_line":False,"typed_import":{"name":"native_linux_int_pow_scalar_v1","parameters":[1,3],"result":1,"effects":8}},
            "modules":build["modules"],"linked_sha256":build["linked_sha256"],"import_relocations":build["native_import_relocations"],
            "scope":"ordinary captured scaled decimal, exact external math provider"}
        if args.write_manifest:DEPENDENCY.write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
        else:assert json.loads(DEPENDENCY.read_text())==manifest
        sd=d/"refs";sd.mkdir();refs,creports,csha=old.cbuild(sd)
        name=lambda op:fns["native_linux_"+op+"_v1"];local={op:name(op) for op in old.OPS}
        counts={op:0 for op in local};codes={"0":0,"EINVAL":0,"ERANGE":0};stream=hashlib.sha256()
        for row in old.corpus():
            rc,want=old.check(local,refs,*row);counts[row[0]]+=1;codes["0" if rc==0 else "EINVAL" if rc==old.EINVAL else "ERANGE"]+=1
            stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
        assert (counts,codes,stream.hexdigest())==(previous["valid_rows_by_export"],previous["original_return_counts"],previous["result_stream_sha256"])
        # Actual provider direct boundary, not a second claim of the
        # other project's full original corpus. All exponents needed
        # for admitted scaling are 0..19.
        scalar=name("int_pow_scalar")
        for exp in range(20):assert scalar(10,exp)==10**exp
        g=Guard(struct.pack("<QQ",10,19),True);dest=WriteGuard(b"\x91"*8,True)
        try:assert name("int_pow")(g.pointer,16,dest.pointer,8)==0;dest.check((10**19).to_bytes(8,"little"))
        finally:g.close();dest.close()
        # Old malformed result/capture controls remain unchanged.
        invalid=0
        for op in old.OPS:
            for data,out in ((b"1",b"\x91"*8),(b"0"*4096+b"\0",b"\x91"*8),(b"1\0",b"\x91"*7)):
                sg=Guard(data,True);dg=WriteGuard(out,True)
                try:assert local[op](sg.pointer,len(data),0,dg.pointer,len(out))==INVALID;dg.check(out);invalid+=1
                finally:sg.close();dg.close()
        # A separately compiled wrong power provider replaces squaring by
        # doubling; exact unchanged decimal caller consumes wrong factor.
        pow_src=POW.read_bytes();needle=b'nextb:u64 = int.mul.wrap(sb,sb)';assert pow_src.count(needle)==1
        md=d/"wrong-pow";md.mkdir();mf,mb=build_graph(comp,rows,md,26,5,{"linux_int_pow_v1":pow_src.replace(needle,b'nextb:u64 = int.add.wrap(sb,sb)')})
        expected={r["module"]:r["object_sha256"] for r in build["modules"]};changed={r["module"]:r["object_sha256"] for r in mb["modules"]}
        assert [n for n in expected if expected[n]!=changed[n]]==["linux_int_pow_v1"]
        g=Guard(b"1\0",True);dg=WriteGuard(b"\x91"*8,True)
        try:
            assert mf["native_linux_kstrtoudec64_v1"](g.pointer,2,2,dg.pointer,8)==0;dg.check((20).to_bytes(8,"little"))
            assert old.model(old.OPS[0],g.data,2,dg.data)[1]==(100).to_bytes(8,"little")
        finally:g.close();dg.close()
        total=sum(counts.values())
        report={"status":"PASS","scope":"ordinary scaled decimal exact cross-PR int_pow reuse","full_linux_acceptance":"HOLD",
                "source_sha256":sha(SOURCE.read_bytes()),"compiler_sha256":COMPILER_SHA,"historical_source_sha256":previous["source_sha256"],
                "manifest_sha256":sha(DEPENDENCY.read_bytes()),"build":build,"external_pow_source_blob":POW_BLOB,"external_pow_object_sha256":POW_OBJ,
                "valid_rows_by_export":counts,"valid_rows":total,"original_c_comparisons":total*len(refs),"original_return_counts":codes,
                "all_prior_result_streams_identical":True,"result_stream_sha256":stream.hexdigest(),"original_c_sha256":csha,"original_references":creports,
                "external_provider_boundaries":21,"malformed_unchanged_rows":invalid,"compiled_wrong_pow_provider_rejected":True,
                "wrong_external_pow_object_sha256":changed["linux_int_pow_v1"],"unchanged_objects_in_wrong_provider_graph":3,
                "production_symbols_replaced":0}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","rows":total,"original_c_comparisons":total*len(refs),"exact_external_object":POW_OBJ}))
if __name__=="__main__":main()
