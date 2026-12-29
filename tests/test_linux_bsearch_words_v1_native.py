#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary readonly HIA search against actual retained Linux bsearch."""
from __future__ import annotations
import argparse, ast
from collections import Counter
import ctypes as C
import gzip, hashlib, json, mmap
from pathlib import Path
import shutil, subprocess, sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_linux_bsearch_words_v1 as author
import linux_bsearch_words_v1_cases as catalog
import hia_primitives_native as native
import hia_link_views_support as views

SCHEMA="heptakernel.linux-bsearch-words-native.v1"
LOCK=ROOT/"compatibility/native-linux-bsearch-words-v1-linux-source-lock.json"
REF=ROOT/"tests/linux_reference/bsearch_words_v1_locked"
SHIM=ROOT/"tests/linux_reference/bsearch_words_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/native_bsearch_words_v1_oracle.c"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
ORACLE_NAMES=("oracle_bsearch_u64","oracle_bsearch_i64")
SCOPE=dict(guest_calls=0,default_runtime_adopted=False,full_linux_acceptance="HOLD",
           raw_pointer_return_abi=False,heterogeneous_comparators=False,physical_memory_operations=False)
def encoded(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)
def same(actual,expected,message):
    native.require(encoded(actual)==encoded(expected),message)
def strict(raw):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError("Duplicate JSON key")
            result[key]=value
        return result
    def invalid(value):raise ValueError("Nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def identity(path):return native.identity(Path(path))
def saved(path,value):
    path=Path(path)
    with path.open("x",encoding="utf-8") as stream:stream.write(json.dumps(value,indent=2,sort_keys=True)+"\n")
def contract():
    same(author.SOURCE.read_bytes().hex(),author.generate().hex(),"Source differs from deterministic author")
    abi=strict(author.ABI.read_bytes())
    same(abi,author.contract(author.generate()),"ABI differs")
    return abi
def inputs():
    paths={Path(__file__).resolve(),Path(author.__file__).resolve(),Path(catalog.__file__).resolve(),
           Path(native.__file__).resolve(),Path(views.__file__).resolve(),author.SOURCE,author.ABI,LOCK,WRAPPER,\
           ROOT/"tests/replay_linux_bsearch_words_v1.py"}
    paths.update(REF.rglob("*"))
    paths.update(SHIM.rglob("*"))
    paths.update((ROOT/"compatibility").glob("hia*-lock.json"))
    paths.add(ROOT/"compatibility/disk-init-boot-stack-abi.json")
    paths.add(ROOT/"src/hia_view_prelink.hepta")
    pending=[p for p in paths if p.suffix==".py" and p.is_file()]
    visited=set()
    while pending:
        path=pending.pop()
        if path in visited:continue
        visited.add(path)
        tree=ast.parse(path.read_text())
        names=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):names.extend(a.name.split(".")[0] for a in node.names)
            if isinstance(node,ast.ImportFrom) and node.module:names.append(node.module.split(".")[0])
        for name in names:
            for folder in (ROOT/"tests",ROOT/"tools"):
                candidate=folder/(name+".py")
                if candidate.is_file() and candidate not in visited:
                    paths.add(candidate);pending.append(candidate)
    return {str(p.resolve().relative_to(ROOT)):identity(p) for p in sorted(paths) if p.is_file()}
def source_snapshot(output):
    result=inputs()
    for name,row in result.items():
        raw=(ROOT/name).read_bytes()
        same(len(raw),row["bytes"],"Source changed before snapshot")
        same(native.sha(raw),row["sha256"],"Source changed before snapshot")
        destination=output/"source-inputs"/name
        destination.parent.mkdir(parents=True,exist_ok=True)
        with destination.open("xb") as stream:stream.write(raw)
    return result
def root_bytes(payload,alignment):
    return bytes([0xa5])*(32+alignment)+payload+bytes([0x5a])*32
class Buffer:
    def __init__(self,payload,alignment):
        self.length=len(payload);self.alignment=alignment
        self.initial=root_bytes(payload,alignment)
        self.owner=(C.c_ubyte*len(self.initial)).from_buffer_copy(self.initial)
        self.address=C.addressof(self.owner)+32+alignment
        native.require(self.address%8==alignment,"Physical alignment differs")
    def complete(self):return bytes(self.owner)
def public_case(case):
    return {k:v for k,v in case.items() if k!="payload"}
def verify_observation(row,index,case):
    model=catalog.expected(case)
    before=root_bytes(case["payload"],case["alignment"])
    result=row["result"]
    native.require(catalog.legal(result,model),"HIA result is outside the independent bisect interval")
    if model["admitted"]:
        reference=row["linux"]
        native.require(isinstance(reference,dict),"Missing actual Linux observation")
        c_result=reference["result"]
        native.require(catalog.legal(c_result,model),"Linux result is outside the independent bisect interval")
        same(result,c_result,"Actual HIA/Linux pivot results differ")
        expected_reference=dict(result=c_result,before_hex=before.hex(),after_hex=before.hex(),
                                address_mod8=case["alignment"],
                                subrange_address_mod8=(case["alignment"]+case["offset"])%8)
    else:expected_reference=None
    expected=dict(index=index,**public_case(case),model=model,result=result,
                  before_hex=before.hex(),after_hex=before.hex(),
                  address_mod8=case["alignment"],
                  subrange_address_mod8=(case["alignment"]+case["offset"])%8,
                  linux=expected_reference)
    same(row,expected,"Ordinary case/order/input/root/guard changed")
    return model

def reference_files():
    lock=strict(LOCK.read_bytes())
    same(lock["commit"],LINUX_COMMIT,"Wrong Linux commit")
    same(lock["repository"],"gregkh/linux","Wrong Linux repository")
    expected=("lib/bsearch.c","include/linux/bsearch.h","include/linux/types.h")
    same([r["upstream_path"] for r in lock["files"]],list(expected),"Wrong locked source list")
    originals={}
    for row in lock["files"]:
        path=ROOT/row["local_path"]
        native.require(path.resolve()==(REF/row["upstream_path"]).resolve(),"Wrong original source path")
        raw=path.read_bytes()
        same(len(raw),row["bytes"],"Wrong Linux source length")
        same(native.sha(raw),row["sha256"],"Wrong Linux source hash")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),row["git_blob"],"Wrong Linux Git object")
        originals[row["upstream_path"]]=raw
    typedefs=(
      "typedef void (*swap_r_func_t)(void *a, void *b, int size, const void *priv);",
      "typedef void (*swap_func_t)(void *a, void *b, int size);",
      "typedef int (*cmp_r_func_t)(const void *a, const void *b, const void *priv);",
      "typedef int (*cmp_func_t)(const void *a, const void *b);")
    shim=(SHIM/"linux/types.h").read_bytes()
    for row in typedefs:
        native.require(originals["include/linux/types.h"].count(row.encode())==1 and
                       shim.count(row.encode())==1,"Callback typedef differs")
    return {"lib/bsearch.c":originals["lib/bsearch.c"],
            "include/linux/bsearch.h":originals["include/linux/bsearch.h"],
            "include/linux/types.h":shim,
            "include/linux/export.h":(SHIM/"linux/export.h").read_bytes(),
            "include/linux/kprobes.h":(SHIM/"linux/kprobes.h").read_bytes(),
            "oracle.c":WRAPPER.read_bytes()}
def reference_argv(compiler,output):
    return [str(compiler),"-std=gnu11","-O2","-fno-builtin","-fno-strict-aliasing",
            "-fno-stack-protector","-DCONFIG_64BIT=1","-nostdlib","-shared","-fPIC",
            "-Wl,--no-undefined","-Wl,-Bsymbolic","-Wl,--build-id=none","-Wl,-z,noexecstack",
            "-I"+str(output/"include"),"-o",str(output/"linux-bsearch.so"),
            str(output/"lib/bsearch.c"),str(output/"oracle.c")]
def linux_reference(output):
    output.mkdir(exist_ok=False)
    files=reference_files()
    for name,raw in files.items():
        p=output/name;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("xb") as stream:stream.write(raw)
    cc=shutil.which("cc");native.require(cc is not None,"A host C compiler is required")
    cc=Path(cc).resolve();argv=reference_argv(cc,output)
    process=subprocess.run(argv,capture_output=True,timeout=90)
    (output/"compile.stdout").write_bytes(process.stdout)
    (output/"compile.stderr").write_bytes(process.stderr)
    receipt=dict(schema="heptakernel.linux-bsearch-host-oracle.v1",status="COMPILED" if process.returncode==0 and not process.stdout and not process.stderr else "FAIL",output=str(output),
                 upstream_commit=LINUX_COMMIT,argv=argv,exit_code=process.returncode,
                 compiler=identity(cc),files={name:identity(output/name) for name in files},
                 stdout=identity(output/"compile.stdout"),stderr=identity(output/"compile.stderr"))
    saved(output/"compile-receipt.json",receipt)
    native.require(process.returncode==0 and not process.stdout and not process.stderr,
                   "Pinned Linux source compilation failed")
    library=output/"linux-bsearch.so"
    parsed=native.inspect_oracle_library(library,ORACLE_NAMES)
    loaded=C.CDLL(str(library))
    for name in ORACLE_NAMES:
        fn=getattr(loaded,name);fn.argtypes=[C.c_uint64,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64
    section=parsed["sections"][".text"]
    first=C.cast(getattr(loaded,ORACLE_NAMES[0]),C.c_void_p).value
    address=first-parsed["symbols"][ORACLE_NAMES[0]]["value"]+section["address"]
    raw=C.string_at(address,len(section["data"]))
    same(raw.hex(),section["data"].hex(),"Loaded Linux text differs")
    (output/"loaded.text").write_bytes(raw)
    receipt.update(status="PASS",library=identity(library),loaded_text=identity(output/"loaded.text"),
                   load_address=address,loaded_text_bound_to_elf=True)
    saved(output/"report.json",receipt)
    return loaded,address,raw,receipt
def verify_reference(receipt):
    output=Path(receipt["output"])
    same(receipt["status"],"PASS","Incomplete Linux reference")
    same(receipt["upstream_commit"],LINUX_COMMIT,"Linux reference commit differs")
    for name in ("compiler","library","stdout","stderr","loaded_text"):
        same(identity(receipt[name]["path"]),receipt[name],"Changed Linux reference "+name)
    same(receipt["argv"],reference_argv(receipt["compiler"]["path"],output),"Changed Linux command")
    same(receipt["exit_code"],0,"Failed Linux compilation")
    native.require(not Path(receipt["stdout"]["path"]).read_bytes() and
                   not Path(receipt["stderr"]["path"]).read_bytes(),"Linux compile output differs")
    files=reference_files()
    same(receipt["files"],{name:identity(output/name) for name in files},"Changed Linux compile files")
    for name,raw in files.items():same((output/name).read_bytes().hex(),raw.hex(),"Changed Linux file "+name)
    parsed=native.inspect_oracle_library(receipt["library"]["path"],ORACLE_NAMES)
    same(Path(receipt["loaded_text"]["path"]).read_bytes().hex(),
         parsed["sections"][".text"]["data"].hex(),"Linux loaded text record differs")
    same(receipt["loaded_text_bound_to_elf"],True,"Missing loaded text binding")
def mapped_bytes(view):
    return bytes(view.mapping[view.prefix:view.prefix+view.accessible_size])
def mapping_expected(payload,after):
    size=((len(payload)+64+4095)//4096)*4096
    at=size-len(payload);before=bytes([0xa5])*at+payload
    expected=bytes([0xa5])*at+after
    return dict(page_bytes=4096,mapped_bytes=size,logical_offset=at,
                before_hex=before.hex(),after_hex=expected.hex(),suffix_prot_none=True)
def verify_guard_row(row,index,case):
    model=catalog.expected(case)
    payload=case["payload"]
    before=mapping_expected(payload,payload)
    result=row["result"]
    native.require(catalog.legal(result,model),"Protected HIA result outside independent interval")
    if model["admitted"]:
        reference=row["linux"]
        native.require(isinstance(reference,dict),"Missing protected Linux observation")
        native.require(catalog.legal(reference["result"],model),"Protected Linux result outside independent interval")
        same(result,reference["result"],"Protected HIA/Linux pivot differs")
        expected_reference=dict(result=result,mapping=before,readonly=True)
    else:expected_reference=None
    expected=dict(index=index,**public_case(case),model=model,result=result,
                  mapping=before,readonly=True,linux=expected_reference)
    same(row,expected,"Protected actual mapping/input/order/guard differs")
    return model

def load_record(loaded,directory,stem):
    raw=C.string_at(loaded.address,len(loaded.text))
    same(raw.hex(),loaded.text.hex(),"Actual loaded complete text differs")
    path=directory/(stem+".before.text");path.write_bytes(raw)
    return dict(library=identity(loaded.report["library"]["path"]),
                load_address=loaded.address,before=identity(path),after=None)
def finish_load(loaded,record,directory,stem):
    loaded.check()
    raw=C.string_at(loaded.address,len(loaded.text))
    path=directory/(stem+".after.text");path.write_bytes(raw)
    record["after"]=identity(path)
    same(raw.hex(),loaded.text.hex(),"Actual loaded complete text changed")
def verify_load(row,build):
    same(row["library"],build["library"],"Loaded library binding changed")
    native.require(type(row["load_address"]) is int and 0<row["load_address"]<1<<64,
                   "Invalid observed text address")
    parsed=native.elf(Path(build["library"]["path"]).read_bytes())
    text=parsed["sections"][".text"]["data"]
    for key in ("before","after"):
        same(identity(row[key]["path"]),row[key],"Changed actual loaded text file")
        same(Path(row[key]["path"]).read_bytes().hex(),text.hex(),"Saved loaded text differs from ELF")
def load_existing_reference(receipt):
    verify_reference(receipt)
    parsed=native.inspect_oracle_library(receipt["library"]["path"],ORACLE_NAMES)
    loaded=C.CDLL(receipt["library"]["path"])
    for name in ORACLE_NAMES:
        function=getattr(loaded,name)
        function.argtypes=[C.c_uint64,C.c_void_p,C.c_size_t]
        function.restype=C.c_uint64
    section=parsed["sections"][".text"]
    first=C.cast(getattr(loaded,ORACLE_NAMES[0]),C.c_void_p).value
    address=first-parsed["symbols"][ORACLE_NAMES[0]]["value"]+section["address"]
    raw=C.string_at(address,len(section["data"]))
    same(raw.hex(),section["data"].hex(),"Child actual Linux text differs")
    return loaded,address,raw
def protected_worker(build_path,reference_path,trace):
    native.require(mmap.PAGESIZE==4096,"This acquisition profile uses 4096-byte pages")
    build=strict(build_path.read_bytes())
    loaded=native.Loaded(build)
    load=load_record(loaded,trace.parent,"protected-subject")
    reference=strict(reference_path.read_bytes())
    oracle,address,original_text=load_existing_reference(reference)
    c_before=trace.with_name("protected-linux.before.text");c_before.write_bytes(original_text)
    counts=Counter();oracle_count=0
    with gzip.open(trace,"xt",encoding="utf-8") as stream:
        for index,case in enumerate(catalog.guard_cases()):
            payload=case["payload"]
            view=views.GuardedView(payload,readonly=True,guard_end=True)
            try:
                before=mapped_bytes(view)
                loaded.check()
                value=loaded[case["name"]](case["key"],view.address,case["length"],
                                           case["offset"],case["count"])
                observed=mapped_bytes(view);loaded.check()
                state=mapping_expected(payload,payload)
                state.update(before_hex=before.hex(),after_hex=observed.hex())
                reference_row=None
                if catalog.expected(case)["admitted"]:
                    other=views.GuardedView(payload,readonly=True,guard_end=True)
                    try:
                        original=mapped_bytes(other)
                        fn=getattr(oracle,ORACLE_NAMES[catalog.NAMES.index(case["name"])])
                        c_value=fn(case["key"],other.address+case["offset"],case["count"])
                        c_after=mapped_bytes(other)
                        mapping=mapping_expected(payload,payload)
                        mapping.update(before_hex=original.hex(),after_hex=c_after.hex())
                        reference_row=dict(result=c_value,mapping=mapping,readonly=True)
                        oracle_count+=1
                    finally:other.close()
                row=dict(index=index,**public_case(case),model=catalog.expected(case),
                         result=value,mapping=state,readonly=True,linux=reference_row)
                stream.write(encoded(row)+"\n");stream.flush()
                verify_guard_row(row,index,case)
                counts[case["kind"]]+=1
            finally:view.close()
    finish_load(loaded,load,trace.parent,"protected-subject")
    c_after=trace.with_name("protected-linux.after.text")
    c_after.write_bytes(C.string_at(address,len(original_text)))
    same(c_after.read_bytes().hex(),original_text.hex(),"Protected Linux loaded text changed")
    loads=trace.with_name("protected-loads.json")
    saved(loads,dict(subject=load,linux=dict(library=reference["library"],load_address=address,
                                          before=identity(c_before),after=identity(c_after))))
    print(encoded(dict(status="PASS",native_calls=sum(counts.values()),categories=dict(counts),
                       linux_oracle_calls=oracle_count,trace=identity(trace),loads=identity(loads))))

def verify_protected(receipt,build_path,reference,python):
    reference_path=Path(reference["output"])/"report.json"
    expected_argv=[python,"-I","-S","-B",str(Path(__file__).resolve()),
                   "--protected-worker",str(build_path),"--reference-report",str(reference_path),
                   "--trace",receipt["trace"]["path"]]
    same(receipt["argv"],expected_argv,"Protected command differs")
    same(receipt["exit_code"],0,"Protected worker failed")
    for name in ("stdout","stderr","trace","loads"):
        same(identity(receipt[name]["path"]),receipt[name],"Changed protected "+name)
    native.require(not Path(receipt["stderr"]["path"]).read_bytes(),"Protected worker diagnostics")
    counts=Counter();oracle_count=0
    with gzip.open(receipt["trace"]["path"],"rt",encoding="utf-8") as stream:
        for index,case in enumerate(catalog.guard_cases()):
            line=stream.readline();native.require(bool(line),"Missing protected record")
            model=verify_guard_row(strict(line),index,case)
            counts[case["kind"]]+=1;oracle_count+=model["admitted"]
        same(stream.read(),"","Trailing protected records")
    loads=strict(Path(receipt["loads"]["path"]).read_bytes())
    verify_load(loads["subject"],strict(build_path.read_bytes()))
    verify_load(loads["linux"],reference)
    same(strict(Path(receipt["stdout"]["path"]).read_bytes()),
         dict(status="PASS",native_calls=sum(counts.values()),categories=dict(counts),
              linux_oracle_calls=oracle_count,trace=receipt["trace"],loads=receipt["loads"]),
         "Protected summary differs")
    return dict(counts),oracle_count

def control_case(variant,name,values,key):
    return catalog.control_case(variant,name,values,key)

def verify_control_observation(row,variant,case,wrong_result):
    model=catalog.expected(case)
    native.require(not catalog.legal(wrong_result,model),"Wrong control does not distinguish defect")
    correct=row["linux"]["result"]
    native.require(catalog.legal(correct,model),"Control Linux result outside independent interval")
    before=root_bytes(case["payload"],case["alignment"]).hex()
    same(row,dict(variant=variant,**public_case(case),model=model,result=wrong_result,
                  before_hex=before,after_hex=before,address_mod8=case["alignment"],
                  linux=dict(result=correct,before_hex=before,after_hex=before,
                             address_mod8=case["alignment"]),discrepancy_detected=True),
         "Actual incorrect observation changed")

def controls(output,core,compiler,exports,oracle):
    results=[]
    for variant,name,values,key,wrong in catalog.CONTROLS:
        directory=output/"controls"/variant;directory.mkdir(parents=True,exist_ok=False)
        source=directory/"incorrect.hepta";source.write_bytes(author.generate(variant))
        build=native.build(directory/"build",source,exports,core,compiler)
        loaded=native.Loaded(build)
        load=load_record(loaded,directory,"loaded")
        case=control_case(variant,name,values,key)
        root=Buffer(case["payload"],case["alignment"])
        before=root.complete();loaded.check()
        value=loaded[name](case["key"],root.address,case["length"],case["offset"],case["count"])
        after=root.complete();loaded.check()
        other=Buffer(case["payload"],case["alignment"]);original=other.complete()
        function=getattr(oracle,ORACLE_NAMES[catalog.NAMES.index(name)])
        reference=function(case["key"],other.address+case["offset"],case["count"])
        row=dict(variant=variant,**public_case(case),model=catalog.expected(case),result=value,
                 before_hex=before.hex(),after_hex=after.hex(),address_mod8=root.address%8,
                 linux=dict(result=reference,before_hex=original.hex(),
                            after_hex=other.complete().hex(),address_mod8=other.address%8),
                 discrepancy_detected=value!=reference)
        saved(directory/"observation.json",row)
        verify_control_observation(row,variant,case,wrong)
        finish_load(loaded,load,directory,"loaded");saved(directory/"loaded.json",load)
        results.append(dict(variant=variant,build=identity(directory/"build/report.json"),
                            observation=identity(directory/"observation.json"),source=identity(source),
                            loaded=identity(directory/"loaded.json")))
    return results

def verify_controls(rows,exports):
    same(len(rows),len(catalog.CONTROLS),"Control count differs")
    for row,(variant,name,values,key,wrong) in zip(rows,catalog.CONTROLS,strict=True):
        same(row["variant"],variant,"Control order differs")
        for field in ("build","observation","source","loaded"):
            same(identity(row[field]["path"]),row[field],"Changed control "+field)
        same(Path(row["source"]["path"]).read_bytes().hex(),author.generate(variant).hex(),
             "Wrong incorrect source")
        build=strict(Path(row["build"]["path"]).read_bytes())
        same(build["source"],row["source"],"Control source not bound to build")
        same(build["exports"],exports,"Control exports differ")
        native.verify_build(build)
        verify_load(strict(Path(row["loaded"]["path"]).read_bytes()),build)
        verify_control_observation(strict(Path(row["observation"]["path"]).read_bytes()),
                                   variant,control_case(variant,name,values,key),wrong)

def artifacts(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p!=output/"report.json"}
def verify_report(report):
    same(report["schema"],SCHEMA,"Wrong schema");same(report["status"],"PASS","Incomplete run")
    same(report["scope"],SCOPE,"Scope changed")
    same(report["literal_checks"],catalog.literal_checks(),"Literal checks changed")
    abi=contract();output=Path(report["output"])
    for name,row in report["inputs"].items():
        path=Path(name)
        native.require(not path.is_absolute() and all(part not in ("..",".","") for part in path.parts),
                       "Invalid source-relative path")
        same(identity(ROOT/path),row,"Source identity changed")
        snapshot=output/"source-inputs"/path
        same(snapshot.read_bytes().hex(),(ROOT/path).read_bytes().hex(),"Source snapshot changed")
    same(report["inputs"],inputs(),"Source closure changed")
    same(identity(report["python"]["path"]),report["python"],"Python changed")
    same(identity(report["build_report"]["path"]),report["build_report"],"Build report changed")
    build=strict(Path(report["build_report"]["path"]).read_bytes())
    same(build["source"],identity(author.SOURCE),"Wrong production source")
    same(build["exports"],abi["exports"],"Wrong production exports")
    native.verify_build(build)
    verify_load(report["loaded_subject"],build)
    verify_reference(report["linux_reference"])
    verify_load(report["loaded_linux"],report["linux_reference"])
    counts=Counter();families=Counter();oracle_count=refused=0;root_bytes_compared=0
    same(identity(report["journal"]["path"]),report["journal"],"Journal changed")
    with gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:
        for index,case in enumerate(catalog.cases()):
            line=stream.readline();native.require(bool(line),"Missing ordinary observation")
            row=strict(line);model=verify_observation(row,index,case)
            counts[case["name"]]+=1;families[case["label"]]+=1
            refused+=not model["admitted"];oracle_count+=model["admitted"]
            root_bytes_compared+=len(bytes.fromhex(row["before_hex"]))*2
            if row["linux"] is not None:
                root_bytes_compared+=len(bytes.fromhex(row["linux"]["before_hex"]))*2
        same(stream.read(),"","Trailing ordinary observations")
    same(report["ordinary_calls"],sum(counts.values()),"Ordinary call count changed")
    same(report["by_export"],dict(counts),"Export counts changed")
    same(report["by_family"],dict(families),"Case family counts changed")
    same(report["ordinary_linux_oracle_calls"],oracle_count,"Linux oracle count changed")
    same(report["ordinary_root_and_guard_bytes_compared"],root_bytes_compared,"Root byte count differs")
    same(report["refused_calls"],refused,"Shape refusal count changed")
    protected,protected_c=verify_protected(report["protected"],Path(report["build_report"]["path"]),
                                         report["linux_reference"],report["python"]["path"])
    same(report["protected_calls"],sum(protected.values()),"Protected count changed")
    same(report["protected_linux_oracle_calls"],protected_c,"Protected Linux count changed")
    same(report["subject_calls"],sum(counts.values())+sum(protected.values()),"Subject count changed")
    verify_controls(report["controls"],abi["exports"])
    same(report["incorrect_variant_calls"],len(catalog.CONTROLS),"Incorrect variant count differs")
    same(report["linux_oracle_calls"],oracle_count+protected_c+len(catalog.CONTROLS),
         "Total Linux oracle count differs")
    same(report["artifacts"],artifacts(output),"Artifact inventory changed")
    return dict(status="PASS",saved_ordinary_calls=sum(counts.values()),
                saved_protected_calls=sum(protected.values()),
                saved_linux_oracle_calls=oracle_count+protected_c+len(catalog.CONTROLS),
                saved_incorrect_calls=len(catalog.CONTROLS),static_builds_recomputed=4,
                new_subject_calls=0,new_linux_oracle_calls=0,new_compiler_calls=0,new_library_loads=0)

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    abi=contract()
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),scope=SCOPE,python=identity(sys.executable),
                literal_checks=catalog.literal_checks())
    try:
        if args.build_report:
            build_path=args.build_report.resolve();build=strict(build_path.read_bytes())
            same(build["source"],identity(author.SOURCE),"Wrong existing subject source")
            same(build["exports"],abi["exports"],"Wrong existing subject exports")
            native.verify_build(build)
        else:
            build=native.build(output/"build",author.SOURCE,abi["exports"],
                               args.core_compiler,args.disjoint_compiler_dir)
            build_path=output/"build/report.json"
        report["build_report"]=identity(build_path)
        report["inputs"]=source_snapshot(output)
        loaded=native.Loaded(build)
        subject_load=load_record(loaded,output,"loaded-subject")
        oracle,oracle_address,oracle_text,reference=linux_reference(output/"linux-reference")
        report["linux_reference"]=reference
        c_before=output/"loaded-linux.before.text";c_before.write_bytes(C.string_at(oracle_address,len(oracle_text)))
        counts=Counter();families=Counter();oracle_count=refused=0;root_bytes_compared=0
        journal=output/"observations.jsonl.gz"
        with gzip.open(journal,"xt",encoding="utf-8") as stream:
            for index,case in enumerate(catalog.cases()):
                root=Buffer(case["payload"],case["alignment"])
                before=root.complete();loaded.check()
                actual=loaded[case["name"]](case["key"],root.address,case["length"],
                                           case["offset"],case["count"])
                after=root.complete();loaded.check()
                reference_row=None;model=catalog.expected(case)
                if model["admitted"]:
                    copy=Buffer(case["payload"],case["alignment"]);original=copy.complete()
                    fn=getattr(oracle,ORACLE_NAMES[catalog.NAMES.index(case["name"])])
                    code=fn(case["key"],copy.address+case["offset"],case["count"])
                    reference_row=dict(result=code,before_hex=original.hex(),after_hex=copy.complete().hex(),
                                       address_mod8=copy.address%8,
                                       subrange_address_mod8=(copy.address+case["offset"])%8)
                    oracle_count+=1
                row=dict(index=index,**public_case(case),model=model,result=actual,before_hex=before.hex(),
                         after_hex=after.hex(),address_mod8=root.address%8,
                         subrange_address_mod8=(root.address+case["offset"])%8,linux=reference_row)
                stream.write(encoded(row)+"\n");stream.flush()
                verify_observation(row,index,case)
                counts[case["name"]]+=1;families[case["label"]]+=1;refused+=actual==catalog.INVALID
                root_bytes_compared+=len(before)*2
                if reference_row is not None:root_bytes_compared+=len(original)*2
        report["journal"]=identity(journal)
        trace=output/"protected.jsonl.gz"
        argv=[str(Path(sys.executable).resolve()),"-I","-S","-B",str(Path(__file__).resolve()),
              "--protected-worker",str(build_path),"--reference-report",str(Path(reference["output"])/"report.json"),
              "--trace",str(trace)]
        process=subprocess.run(argv,capture_output=True,timeout=240)
        (output/"protected.stdout").write_bytes(process.stdout)
        (output/"protected.stderr").write_bytes(process.stderr)
        loads=output/"protected-loads.json"
        receipt=dict(argv=argv,exit_code=process.returncode,stdout=identity(output/"protected.stdout"),
                     stderr=identity(output/"protected.stderr"),trace=identity(trace) if trace.exists() else None,
                     loads=identity(loads) if loads.exists() else None)
        saved(output/"protected-process.json",receipt)
        protected,protected_c=verify_protected(receipt,build_path,reference,str(Path(sys.executable).resolve()))
        report.update(ordinary_calls=sum(counts.values()),by_export=dict(counts),by_family=dict(families),
                      ordinary_linux_oracle_calls=oracle_count,refused_calls=refused,protected=receipt,
                      protected_calls=sum(protected.values()),protected_linux_oracle_calls=protected_c,
                      subject_calls=sum(counts.values())+sum(protected.values()),
                      ordinary_root_and_guard_bytes_compared=root_bytes_compared)
        report["controls"]=controls(output,args.core_compiler,args.disjoint_compiler_dir,abi["exports"],oracle)
        report["incorrect_variant_calls"]=len(report["controls"])
        report["linux_oracle_calls"]=oracle_count+protected_c+len(report["controls"])
        finish_load(loaded,subject_load,output,"loaded-subject");report["loaded_subject"]=subject_load
        c_after=output/"loaded-linux.after.text";c_after.write_bytes(C.string_at(oracle_address,len(oracle_text)))
        same(c_after.read_bytes().hex(),oracle_text.hex(),"Linux loaded text changed")
        report["loaded_linux"]=dict(library=reference["library"],load_address=oracle_address,
                                   before=identity(c_before),after=identity(c_after))
        same(report["inputs"],inputs(),"Inputs changed during qualification")
        report["artifacts"]=artifacts(output)
        report["status"]="PASS"
        answer=verify_report(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:saved(output/"report.json",report)
    print(encoded(answer))

def replay(report_path,output):
    raise ValueError("Use the independent public replay_linux_bsearch_words_v1.py driver")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("core-compiler","disjoint-compiler-dir","output","build-report",
                 "protected-worker","reference-report","trace"):
        p.add_argument("--"+name,type=Path)
    args=p.parse_args()
    if args.protected_worker:
        native.require(args.trace is not None and args.reference_report is not None,
                       "Protected worker requires --trace and --reference-report")
        return protected_worker(args.protected_worker.resolve(),args.reference_report.resolve(),args.trace.resolve())
    native.require(args.output is not None,"A fresh output is required")
    native.require(args.core_compiler is not None and args.disjoint_compiler_dir is not None,
                   "Original qualified compilers are required")
    campaign(args)
if __name__=="__main__":main()
