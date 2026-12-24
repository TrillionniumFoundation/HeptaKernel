#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual typed ordinary graph builder with signed scalar i64/i32 ABI binding; v1/v2/v3 unchanged."""
from linux_string_native_v1 import C,P,U,sha,run
from linux_string_move_native_v1 import native,abi_records,link
import re,struct,subprocess
assert __debug__

def build_graph(comp,rows,d,expected_exports,expected_imports,mutated=None):
    mutated={} if mutated is None else mutated
    assert set(mutated)<={r['module'] for r in rows}
    exports={};edges=[];records=[];objects=[]
    for row in rows:
        name=row["module"]
        wrong=name in mutated
        source=mutated[name] if wrong else row["source"]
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
    assert len(exports)==expected_exports and len(edges)==expected_imports
    so=link(d,objects,"ordinary-lib.so");so2=link(d,objects,"ordinary-lib-replay.so")
    assert so.read_bytes()==so2.read_bytes()
    assert {line.split()[-1] for line in run("nm","-D","--defined-only",str(so)).decode().splitlines()}==set(exports)
    missing=[]
    if not mutated:
        for name in sorted({exports[symbol][0] for _,symbol,_ in edges}):
            r=subprocess.run(["ld","-shared","--no-undefined",*(str(obj) for obj in objects if obj.stem!=name),
                              "-o",str(d/"missing.so")],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
            assert r.returncode;missing.append(name)
    lib=C.CDLL(str(so));fns={}
    for name,(_,sig) in exports.items():
        params,result,effects=sig;assert result in (1,3,11,13)
        args=[]
        for p in params:
            if p in (6,7):args += [P,U]
            elif p==3:args.append(C.c_uint32)
            elif p==11:args.append(C.c_int64)
            elif p==13:args.append(C.c_int32)
            else:
                assert p==1;args.append(U)
        fn=getattr(lib,name);fn.argtypes=args;fn.restype={1:U,3:C.c_uint32,11:C.c_int64,13:C.c_int32}[result];fns[name]=fn
    return fns,{"modules":records,"unique_exports":len(exports),"native_import_relocations":len(edges),
                "provider_edges":[{"consumer_module":n,"symbol":s,"provider_module":exports[s][0]} for n,s,_ in edges],
                "linked_sha256":sha(so.read_bytes()),"linked_bytes":so.stat().st_size,"linked_relocations":0,
                "duplicate_link_byte_identical":True,"missing_provider_modules_rejected":missing}

