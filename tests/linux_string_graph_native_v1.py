#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay every qualified generic lib/string.c function in one native HIA graph."""
from linux_string_native_v1 import (
    C,P,U,CAP,MASK,INVALID,Guard,sha,run,
    ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,COMPILER_SHA,ROOT,
)
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_sized_strscpy_native_v1 import locked
import linux_string_native_v1 as reads
import linux_string_write_native_v1 as writes
import linux_sized_strscpy_native_v1 as scpy
import linux_string_search_native_v1 as search
import linux_string_substr_native_v1 as substr
import linux_string_cstr_native_v1 as cstr
import linux_string_set_native_v1 as sets
import linux_string_move_native_v1 as moves
import linux_string_compare_native_v1 as compare
import linux_string_copy_native_v1 as copy
import linux_string_cat_native_v1 as cat
import linux_strsep_native_v1 as sep
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

VALIDATION=ROOT/"validation/native-linux-string-v1-20261224"
MANIFEST=ROOT/"compatibility/native-linux-string-v1-coverage.json"
NULL=(1<<32)-1
assert __debug__

# The mappings refer to prior independently verified reports. Each exact
# source and object is checked again before the graph is linked.
MODULES=(
    ("linux_string_v1","report.json","source_sha256","build","object_sha256"),
    ("linux_string_write_v1","report-write.json","source_sha256","build","object_sha256"),
    ("linux_sized_strscpy_v1","report-strscpy.json","source_sha256","build","object_sha256"),
    ("linux_string_search_v1","report-search.json","source_sha256","build","object_sha256"),
    ("linux_string_substr_v1","report-substr.json","source_sha256","build","object_sha256"),
    ("linux_string_cstr_v1","report-cstr.json","source_sha256","build","object_sha256"),
    ("linux_string_set_v1","report-set.json","source_sha256","build","object_sha256"),
    ("linux_string_move_v1","report-move.json","move_source_sha256","move_build","object_sha256"),
    ("linux_bcmp_v1","report-move.json","bcmp_source_sha256","linked_bcmp_build","caller_object_sha256"),
    ("linux_string_compare_v1","report-compare.json","source_sha256","build","caller_object_sha256"),
    ("linux_string_copy_v1","report-copy.json","source_sha256","build","caller_object_sha256"),
    ("linux_string_cat_v1","report-cat.json","source_sha256","build","caller_object_sha256"),
    ("linux_strsep_v1","report-strsep.json","source_sha256","build","caller_object_sha256"),
)
PAST={name:json.loads((VALIDATION/name).read_text()) for name in set(row[1] for row in MODULES)}
assert all(r["status"]=="PASS" and r["full_linux_acceptance"]=="HOLD" for r in PAST.values())

def build_graph(compiler,directory):
    providers={}
    edges=[]
    objects=[]
    rows=[]
    for name,report,source_key,build_key,object_key in MODULES:
        source=(ROOT/"src"/(name+".hepta")).read_bytes()
        previous=PAST[report]
        assert sha(source)==previous[source_key]
        raw=native(compiler,source)
        assert sha(raw)==previous[build_key][object_key],name
        obj=directory/(name+".o")
        obj.write_bytes(raw)
        objects.append(obj)
        abi=directory/(name+".abi")
        run("objcopy","--dump-section",".hia.abi="+str(abi),str(obj),str(directory/(name+".abi-readback.o")))
        assert obj.read_bytes()==raw
        data=abi.read_bytes()
        count=struct.unpack_from("<Q",data,16)[0]
        records=abi_records(data,count)
        imports={}
        exports={}
        for record in records:
            symbol=record["name"]
            signature=(record["parameters"],record["result"],record["effects"])
            if record["kind"]==2:
                assert symbol not in providers and symbol not in exports
                providers[symbol]=(name,signature)
                exports[symbol]=signature
            elif record["kind"]==1:
                assert symbol not in imports
                imports[symbol]=signature
            else:raise AssertionError(record)
        text=run("readelf","-Wr",str(obj)).decode()
        targets=re.findall(r"R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4",text)
        assert len(targets)==len(re.findall(r"\bR_X86_64_\w+",text))
        assert set(targets)==set(imports)
        for target in targets:edges.append((name,target,imports[target]))
        rows.append({"module":name,"source_sha256":sha(source),"object_sha256":sha(raw),
                     "object_bytes":len(raw),"exports":sorted(exports),
                     "imports":sorted(imports),"import_relocations":targets})
    for module,target,signature in edges:
        assert target in providers and providers[target][1]==signature,(module,target)
    assert len(providers)==35
    so=link(directory,objects,"all-string.so")
    second=link(directory,objects,"all-string-replay.so")
    assert so.read_bytes()==second.read_bytes()
    defined=run("nm","-D","--defined-only",str(so)).decode().splitlines()
    assert {line.split()[-1] for line in defined}==set(providers)
    # The five actual imported provider modules are indispensable. Missing
    # any must fail the linked graph, not silently call libc or a substitute.
    missing=[]
    for module in sorted({providers[target][0] for _,target,_ in edges}):
        result=subprocess.run(["ld","-shared","--no-undefined",*(str(p) for p in objects if p.stem!=module),
                               "-o",str(directory/"missing.so")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
        assert result.returncode
        missing.append(module)
    lib=C.CDLL(str(so))
    fns={}
    for symbol,(_,signature) in providers.items():
        params,result,effects=signature
        assert result==1
        argtypes=[]
        for p in params:
            if p in (6,7):argtypes += [P,U]
            else:
                assert p==1
                argtypes.append(U)
        fn=getattr(lib,symbol);fn.argtypes=argtypes;fn.restype=U
        fns[symbol]=fn
    return fns,providers,{"modules":rows,"unique_exports":len(providers),"native_import_relocations":len(edges),
                          "provider_edges":[{"consumer_module":m,"symbol":t,"provider_module":providers[t][0]} for m,t,_ in edges],
                          "linked_bytes":so.stat().st_size,"linked_sha256":sha(so.read_bytes()),
                          "linked_relocations":0,"duplicate_link_byte_identical":True,
                          "missing_provider_modules_rejected":missing}

def coverage(providers):
    raw=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    definitions=list(re.finditer(r"^(?P<storage>static |__visible )?(?:size_t |ssize_t |int |char \*|void \*)(?P<name>[a-zA-Z_][\w]*)\([^\n]*\)\n\{",raw,re.M))
    actual=[]
    for m in definitions:
        name=m.group("name")
        symbol=name in re.findall(r"EXPORT_SYMBOL\((\w+)\)",raw)
        helper=m.group("storage")=="static "
        if helper:
            assert name=="check_bytes8" and not symbol
            exports=[]
            implementation="internal semantic helper covered by memchr_inv scan; no standalone HIA export"
        elif name=="sized_strscpy":
            exports=["native_linux_sized_strscpy_scalar_v1","native_linux_sized_strscpy_aligned_v1"]
            implementation="profile-selected ordinary checked adapters"
        else:
            exports=["native_linux_"+name+"_v1"]
            implementation="ordinary checked adapter"
        for e in exports:assert e in providers,(name,e)
        actual.append({"linux_function":name,"source_line":raw.count("\n",0,m.start())+1,
                       "linux_export_symbol":symbol,"static_helper":helper,
                       "hia_exports":exports,"hia_modules":sorted({providers[e][0] for e in exports}),
                       "implementation":implementation,"production_call_site_adopted":False})
    assert len(actual)==35 and len({x["linux_function"] for x in actual})==35
    assert sum(x["linux_export_symbol"] for x in actual)==33
    assert sum(x["static_helper"] for x in actual)==1
    assert sorted(e for x in actual for e in x["hia_exports"])==sorted(providers)
    want={"schema":"heptakernel.generic-linux-string-ordinary-coverage.v1",
          "linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
          "source":"lib/string.c","source_git_blob":ORIGINAL_BLOB,"source_sha256":ORIGINAL_SHA,
          "actual_c_function_definitions":35,"actual_export_symbol_macros":33,
          "non_exported_global_functions":1,"static_helpers":1,
          "global_functions_with_ordinary_bounded_hia_candidate":34,
          "standalone_hia_exports":35,"production_c_symbols_replaced":0,
          "unmapped_generic_function_definitions":[],
          "scope":"ordinary x86-64 bounded semantic candidate coverage only",
          "full_linux_acceptance":"HOLD","production_kernel_dispatch":"HOLD",
          "unqualified":["architecture-selected overrides","FORTIFY","32-bit and big-endian semantics",
                         "sized_strscpy efficient-unaligned page crossing and DCACHE load",
                         "kernel warning/BUG side effects","performance","kernel C ABI/pointer ownership and all call-site adoption",
                         "other Linux source files and system acceptance"],
          "functions":actual}
    return want

def subset(fns,names):
    return {n:fns["native_linux_"+n+"_v1"] for n in names}

def screen(name,refs,fns,corpus,check,count_names,expected,hash_output):
    counts={x:0 for x in count_names}
    stream=hashlib.sha256()
    for row in corpus():
        result=check(fns,refs,*row)
        counts[row[0]]+=1
        hash_output(stream,result)
    previous=PAST[expected]
    expected_counts=previous.get("valid_rows_by_export",previous.get("valid_rows_by_profile"))
    assert counts==expected_counts,(name,counts,expected_counts)
    digest=stream.hexdigest()
    assert digest==previous["result_stream_sha256"],(name,digest,previous["result_stream_sha256"])
    return {"suite":name,"valid_rows":sum(counts.values()),"counts":counts,"result_stream_sha256":digest,
            "prior_independent_report":expected,"original_c_comparisons":previous["original_c_comparisons"]}

def scalar_hash(stream,result):stream.update(struct.pack("<Q",result))
def bytes_hash(stream,result):stream.update(struct.pack("<Q",len(result)));stream.update(result)
def tuple_hash(stream,result):
    rc,output=result
    stream.update(struct.pack("<QQ",rc,len(output)));stream.update(output)

def graph_replay(fns,directory):
    outcomes=[]
    d=directory/"reads";d.mkdir();orig,_,_=reads.c_references(d)
    outcomes.append(screen("reads",orig,subset(fns,reads.OPS),reads.corpus,reads.check_case,reads.OPS,"report.json",scalar_hash))
    d=directory/"writes";d.mkdir();orig,_,_=writes.build_c(d)
    outcomes.append(screen("writes",orig,subset(fns,writes.OPS),writes.corpus,writes.check_case,writes.OPS,"report-write.json",bytes_hash))
    d=directory/"scpy";d.mkdir();orig,_,_=scpy.build_c(d)
    sf={"scalar":fns["native_linux_sized_strscpy_scalar_v1"],"aligned":fns["native_linux_sized_strscpy_aligned_v1"]}
    outcomes.append(screen("sized_strscpy",orig,sf,scpy.corpus,scpy.check_case,("scalar","aligned"),"report-strscpy.json",tuple_hash))
    d=directory/"search";d.mkdir();orig,_,_=search.cbuild(d)
    outcomes.append(screen("bounded_search_compare",orig,subset(fns,search.OPS),search.corpus,search.check,search.OPS,"report-search.json",scalar_hash))
    d=directory/"substr";d.mkdir();orig,_,_=substr.build_c(d)
    outcomes.append(screen("substring",orig,subset(fns,substr.OPS),substr.corpus,substr.check,substr.OPS,"report-substr.json",scalar_hash))
    d=directory/"cstr";d.mkdir();orig,_,_=cstr.build_c(d)
    outcomes.append(screen("cstring_search",orig,subset(fns,cstr.OPS),cstr.corpus,cstr.check,cstr.OPS,"report-cstr.json",scalar_hash))
    d=directory/"set";d.mkdir();orig,_,_=sets.build_c(d)
    outcomes.append(screen("set_scan",orig,subset(fns,sets.OPS),sets.corpus,sets.check,sets.OPS,"report-set.json",scalar_hash))
    d=directory/"move";d.mkdir();orig,_,_=moves.build_c(d)
    counts={"memmove":0,"memscan":0,"bcmp":0};stream=hashlib.sha256()
    mf=fns["native_linux_memmove_v1"];sf=fns["native_linux_memscan_v1"];bf=fns["native_linux_bcmp_v1"]
    for row in moves.move_cases():
        got=moves.check_move(mf,orig,*row);counts["memmove"]+=1;bytes_hash(stream,got)
    for a in range(256):
        for b in range(256):
            scalar_hash(stream,moves.check_scan(sf,orig,bytes([a]),b|(1<<32),1));counts["memscan"]+=1
            scalar_hash(stream,moves.check_bcmp(bf,orig,bytes([a]),bytes([b]),1));counts["bcmp"]+=1
    for n in (0,1,7,8,9,15,16,17,63,64,65,4095,4096,4097,65535,65536):
        a=b"z"*n;b=(b"z"*(n-1)+b"a") if n else b""
        for c in (0,ord("z"),ord("a")):
            scalar_hash(stream,moves.check_scan(sf,orig,a,c,n));counts["memscan"]+=1
        for data in (a,b):
            scalar_hash(stream,moves.check_bcmp(bf,orig,a,data,n));counts["bcmp"]+=1
    old=PAST["report-move.json"]
    assert counts==old["valid_rows_by_export"] and stream.hexdigest()==old["result_stream_sha256"]
    outcomes.append({"suite":"move_and_linked_bcmp","counts":counts,"valid_rows":sum(counts.values()),
        "result_stream_sha256":stream.hexdigest(),"prior_independent_report":"report-move.json",
        "original_c_comparisons":old["original_c_comparisons"]})
    d=directory/"compare";d.mkdir();orig,_,_=compare.cbuild(d)
    outcomes.append(screen("linked_cstring_compare",orig,subset(fns,compare.OPS),compare.corpus,compare.check,compare.OPS,"report-compare.json",scalar_hash))
    d=directory/"copy";d.mkdir();orig,_,_=copy.cbuild(d)
    outcomes.append(screen("linked_copy",orig,subset(fns,copy.OPS),copy.corpus,copy.check,copy.OPS,"report-copy.json",tuple_hash))
    d=directory/"cat";d.mkdir();orig,_,_=cat.cbuild(d)
    outcomes.append(screen("linked_cat",orig,subset(fns,cat.OPS),cat.corpus,cat.check,cat.OPS,"report-cat.json",tuple_hash))
    d=directory/"sep";d.mkdir();orig,_,_=sep.cbuild(d)
    steps=sequences=0;stream=hashlib.sha256()
    for row in sep.corpus():
        ss,_,_,_,dd=sep.sequence(fns["native_linux_strsep_v1"],orig,*row)
        steps+=ss;sequences+=1;stream.update(dd)
    old=PAST["report-strsep.json"]
    assert steps==old["valid_steps"] and sequences==old["sequence_rows"] and stream.hexdigest()==old["result_stream_sha256"]
    outcomes.append({"suite":"linked_strsep","valid_rows":steps,"counts":{"sequence_rows":sequences},
        "result_stream_sha256":stream.hexdigest(),"prior_independent_report":"report-strsep.json",
        "original_c_comparisons":old["original_c_comparisons"]})
    return outcomes

def graph_boundary(fns):
    # Exercise every export via the actual single linked graph with guard
    # pages. The prior isolated full regression harnesses have additional
    # malformed-shape and compiled negative controls.
    g=Guard(b"",True)
    z=Guard(b"\0",True)
    w=WriteGuard(b"\0",True)
    checked=set()
    def call(name,args,want):
        symbol="native_linux_"+name+"_v1"
        assert fns[symbol](*args)==want,name
        checked.add(symbol)
    try:
        p=g.base
        call("strnlen",(p,0,1),INVALID)
        call("memchr",(p,0,0,1),INVALID)
        call("memchr_inv",(p,0,0,1),INVALID)
        call("memcmp",(p,0,p,0,1),INVALID)
        for op in ("memset","memset16","memset32","memset64"):call(op,(p,0,0,1),INVALID)
        call("memcpy",(p,0,p,0,1),INVALID)
        for mode in ("scalar","aligned"):call("sized_strscpy_"+mode,(p,0,p,0,0),(-7)&MASK)
        for op in ("strnchr","strnchrnul"):call(op,(p,0,1,0),INVALID)
        for op in ("strncmp","strncasecmp"):call(op,(p,0,p,0,1),INVALID)
        call("strnstr",(p,0,z.pointer,1,MASK),0)
        call("strstr",(p,0,z.pointer,1),0)
        call("strlen",(p,0),INVALID)
        for op in ("strchr","strchrnul","strrchr"):call(op,(p,0,0),INVALID)
        for op in ("strspn","strcspn"):call(op,(z.pointer,1,p,0),0)
        call("strpbrk",(z.pointer,1,p,0),MASK)
        call("memmove",(p,0,0,0,0),0)
        call("memscan",(p,0,0,0),0)
        call("bcmp",(p,0,p,0,0),0)
        for op in ("strcmp","strcasecmp"):call(op,(p,0,z.pointer,1),INVALID)
        for op in ("strcpy","stpcpy"):call(op,(p,0,z.pointer,1),INVALID)
        call("strcat",(p,0,z.pointer,1),INVALID)
        call("strncat",(p,0,p,0,0),0)
        call("strlcat",(w.pointer,1,z.pointer,1,0),INVALID)
        w.check(w.data)
        call("strsep",(p,0,p,0,NULL),MASK)
    finally:g.close();z.close();w.close()
    assert checked==set(fns)
    return sorted(checked)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",required=True,type=Path)
    ap.add_argument("--report",required=True,type=Path)
    ap.add_argument("--write-manifest",action="store_true")
    args=ap.parse_args()
    compiler=args.compiler.resolve()
    assert sha(compiler.read_bytes())==COMPILER_SHA
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fns,providers,build=build_graph(compiler,d)
        manifest=coverage(providers)
        if args.write_manifest:
            MANIFEST.write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
        else:
            assert json.loads(MANIFEST.read_text())==manifest
        boundary=graph_boundary(fns)
        outcomes=graph_replay(fns,d)
        report={"status":"PASS","full_linux_acceptance":"HOLD","scope":"exact ordinary linked generic lib/string.c graph",
                 "compiler_sha256":COMPILER_SHA,"original_sha256":ORIGINAL_SHA,"original_git_blob":ORIGINAL_BLOB,
                 "coverage_manifest_sha256":sha(MANIFEST.read_bytes()),"build":build,
                 "suite_replays":outcomes,"valid_rows":sum(x["valid_rows"] for x in outcomes),
                 "original_c_comparisons":sum(x["original_c_comparisons"] for x in outcomes),
                 "all_independent_valid_result_streams_identical":True,"boundary_export_names":boundary,
                 "production_kernel_dispatch":"HOLD","production_c_symbols_replaced":0}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":report["status"],"valid_rows":report["valid_rows"],
                          "original_c_comparisons":report["original_c_comparisons"],"modules":len(build["modules"]),
                          "exports":build["unique_exports"],"relocations":build["native_import_relocations"],
                          "linked_sha256":build["linked_sha256"],"all_streams_identical":True},sort_keys=True))

if __name__=="__main__":
    main()
