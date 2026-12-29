#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify resident HIA integer sorting against exact retained Linux sort.c."""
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
import author_linux_sort_words_v1 as author
import linux_sort_words_v1_cases as catalog
import hia_primitives_native as native
import hia_link_views_support as views

SCHEMA="heptakernel.linux-sort-words-native.v1"
LOCK=ROOT/"compatibility/native-linux-sort-words-v1-linux-source-lock.json"
REF=ROOT/"tests/linux_reference/sort_words_v1_locked"
SHIM=ROOT/"tests/linux_reference/sort_words_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/native_sort_words_v1_oracle.c"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
ORACLE_NAMES=("oracle_sort_u64","oracle_sort_i64")
SCOPE=dict(guest_calls=0,default_runtime_adopted=False,full_linux_acceptance="HOLD",
           raw_pointer_callback_abi=False,custom_record_sort=False,scheduling=False)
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
           Path(native.__file__).resolve(),Path(views.__file__).resolve(),author.SOURCE,author.ABI,LOCK,WRAPPER}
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
def expected_row(index,case):
    code,after=catalog.expected(case["name"],case["payload"],case["offset"],case["count"])
    before=root_bytes(case["payload"],case["alignment"])
    complete=root_bytes(after,case["alignment"])
    oracle=None if code==catalog.INVALID else dict(result=0,before_hex=before.hex(),after_hex=complete.hex())
    return dict(index=index,**public_case(case),result=code,before_hex=before.hex(),
                after_hex=complete.hex(),linux=oracle)
def reference_files():
    lock=strict(LOCK.read_bytes())
    same(lock["commit"],LINUX_COMMIT,"Wrong Linux commit")
    same(lock["repository"],"gregkh/linux","Wrong Linux repository")
    expected=("lib/sort.c","include/linux/sort.h","include/linux/types.h")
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
    return {"lib/sort.c":originals["lib/sort.c"],
            "include/linux/sort.h":originals["include/linux/sort.h"],
            "include/linux/types.h":shim,
            "include/linux/export.h":(SHIM/"linux/export.h").read_bytes(),
            "include/linux/sched.h":(SHIM/"linux/sched.h").read_bytes(),
            "oracle.c":WRAPPER.read_bytes()}
def reference_argv(compiler,output):
    return [str(compiler),"-std=gnu11","-O2","-fno-builtin","-fno-strict-aliasing",
            "-fno-stack-protector","-DCONFIG_64BIT=1","-nostdlib","-shared","-fPIC",
            "-Wl,--no-undefined","-Wl,-Bsymbolic","-Wl,--build-id=none","-Wl,-z,noexecstack",
            "-I"+str(output/"include"),"-o",str(output/"linux-sort.so"),
            str(output/"lib/sort.c"),str(output/"oracle.c")]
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
    receipt=dict(schema="heptakernel.linux-sort-host-oracle.v1",status="COMPILED" if process.returncode==0 and not process.stdout and not process.stderr else "FAIL",output=str(output),
                 upstream_commit=LINUX_COMMIT,argv=argv,exit_code=process.returncode,
                 compiler=identity(cc),files={name:identity(output/name) for name in files},
                 stdout=identity(output/"compile.stdout"),stderr=identity(output/"compile.stderr"))
    saved(output/"compile-receipt.json",receipt)
    native.require(process.returncode==0 and not process.stdout and not process.stderr,
                   "Pinned Linux source compilation failed")
    library=output/"linux-sort.so"
    parsed=native.inspect_oracle_library(library,ORACLE_NAMES)
    loaded=C.CDLL(str(library))
    for name in ORACLE_NAMES:
        fn=getattr(loaded,name);fn.argtypes=[C.c_void_p,C.c_size_t];fn.restype=C.c_uint64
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
def guard_expected(index,case):
    if case["kind"]=="inaccessible":
        state=mapping_expected(b"",b"")
        return dict(index=index,**case,mapping=state,result=case["expected_result"],readonly=True)
    code,after=catalog.expected(case["name"],case["payload"],case["offset"],case["count"])
    return dict(index=index,**public_case(case),extent=len(case["payload"]),result=code,
                mapping=mapping_expected(case["payload"],after),readonly=False)
def protected_worker(build_path,trace):
    native.require(mmap.PAGESIZE==4096,"This acquisition profile uses 4096-byte pages")
    loaded=native.Loaded(strict(build_path.read_bytes()))
    counts=Counter()
    with gzip.open(trace,"xt",encoding="utf-8") as stream:
        for index,case in enumerate(catalog.guard_cases()):
            payload=case.get("payload",b"")
            view=views.GuardedView(payload,readonly=case["kind"]=="inaccessible",guard_end=True)
            try:
                before=mapped_bytes(view)
                extent=case.get("extent",len(payload))
                loaded.check()
                value=loaded[case["name"]](view.address,extent,case["offset"],case["count"])
                loaded.check()
                observed=mapped_bytes(view)
                row=guard_expected(index,case)
                row["result"]=value;row["mapping"]["before_hex"]=before.hex();row["mapping"]["after_hex"]=observed.hex()
                same(row,guard_expected(index,case),"Protected result/complete mapping differs")
                stream.write(encoded(row)+"\n");stream.flush();counts[case["kind"]]+=1
            finally:view.close()
    print(encoded(dict(status="PASS",native_calls=sum(counts.values()),categories=dict(counts),trace=identity(trace))))
def verify_protected(receipt,build_path,python):
    expected_argv=[python,"-I","-S","-B",str(Path(__file__).resolve()),
                   "--protected-worker",str(build_path),"--trace",receipt["trace"]["path"]]
    same(receipt["argv"],expected_argv,"Protected command differs")
    same(receipt["exit_code"],0,"Protected worker failed")
    for name in ("stdout","stderr","trace"):
        same(identity(receipt[name]["path"]),receipt[name],"Changed protected "+name)
    native.require(not Path(receipt["stderr"]["path"]).read_bytes(),"Protected worker diagnostics")
    counts=Counter()
    with gzip.open(receipt["trace"]["path"],"rt",encoding="utf-8") as stream:
        for index,case in enumerate(catalog.guard_cases()):
            line=stream.readline();native.require(bool(line),"Missing protected record")
            same(strict(line),guard_expected(index,case),"Changed protected mapping or result")
            counts[case["kind"]]+=1
        same(stream.read(),"","Trailing protected records")
    same(strict(Path(receipt["stdout"]["path"]).read_bytes()),
         dict(status="PASS",native_calls=sum(counts.values()),categories=dict(counts),trace=receipt["trace"]),
         "Protected summary differs")
    return dict(counts)
def control_case(variant,name,values):
    return catalog.make(name,values,"compiled-incorrect-"+variant,7,offset=3,suffix=9)
def control_expected(variant,case):
    initial=catalog.values(case["payload"][case["offset"]:case["offset"]+case["count"]*8])
    if variant=="signed-as-unsigned":wrong=sorted(initial)
    elif variant=="truncate-key32":wrong=sorted(initial,key=lambda x:x&0xffffffff)
    elif variant=="omit-final-swap":
        same(initial,[1,2],"Wrong missing-final-swap fixture");wrong=[2,1]
    else:raise ValueError("Unknown control")
    offset=case["offset"];end=offset+8*case["count"]
    wrong_payload=case["payload"][:offset]+catalog.words(wrong)+case["payload"][end:]
    _,correct=catalog.expected(case["name"],case["payload"],offset,case["count"])
    native.require(wrong_payload!=correct,"Control fixture does not distinguish its defect")
    return dict(variant=variant,**public_case(case),result=0,
                before_hex=root_bytes(case["payload"],case["alignment"]).hex(),
                after_hex=root_bytes(wrong_payload,case["alignment"]).hex(),
                correct_after_hex=root_bytes(correct,case["alignment"]).hex(),discrepancy_detected=True)
def controls(output,core,compiler,exports):
    results=[]
    for variant,name,values in catalog.CONTROLS:
        directory=output/"controls"/variant;directory.mkdir(parents=True,exist_ok=False)
        source=directory/"incorrect.hepta";source.write_bytes(author.generate(variant))
        build=native.build(directory/"build",source,exports,core,compiler)
        loaded=native.Loaded(build);case=control_case(variant,name,values)
        root=Buffer(case["payload"],case["alignment"])
        before=root.complete();loaded.check()
        value=loaded[name](root.address,root.length,case["offset"],case["count"])
        after=root.complete();loaded.check()
        row=control_expected(variant,case)
        row.update(result=value,before_hex=before.hex(),after_hex=after.hex(),
                   discrepancy_detected=after.hex()!=row["correct_after_hex"])
        same(row,control_expected(variant,case),"Incorrect implementation did not produce expected discrepancy")
        saved(directory/"observation.json",row)
        results.append(dict(variant=variant,build=identity(directory/"build/report.json"),
                            observation=identity(directory/"observation.json"),source=identity(source)))
    return results
def verify_controls(rows,exports):
    same(len(rows),len(catalog.CONTROLS),"Control count differs")
    for row,(variant,name,values) in zip(rows,catalog.CONTROLS,strict=True):
        same(row["variant"],variant,"Control order differs")
        for key in ("build","observation","source"):
            same(identity(row[key]["path"]),row[key],"Changed control "+key)
        same(Path(row["source"]["path"]).read_bytes().hex(),author.generate(variant).hex(),"Wrong incorrect source")
        build=strict(Path(row["build"]["path"]).read_bytes())
        same(build["source"],row["source"],"Control source not bound to build")
        same(build["exports"],exports,"Control exports differ")
        native.verify_build(build)
        same(strict(Path(row["observation"]["path"]).read_bytes()),
             control_expected(variant,control_case(variant,name,values)),"Changed actual incorrect observation")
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
    verify_reference(report["linux_reference"])
    counts=Counter();families=Counter();oracle_count=refused=0
    same(identity(report["journal"]["path"]),report["journal"],"Journal changed")
    with gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream:
        for index,case in enumerate(catalog.cases()):
            line=stream.readline();native.require(bool(line),"Missing ordinary observation")
            expected=expected_row(index,case);same(strict(line),expected,"Changed ordinary result or full root")
            counts[case["name"]]+=1;families[case["label"]]+=1
            refused+=expected["result"]==catalog.INVALID;oracle_count+=expected["linux"] is not None
        same(stream.read(),"","Trailing ordinary observations")
    same(report["ordinary_calls"],sum(counts.values()),"Ordinary call count changed")
    same(report["by_export"],dict(counts),"Export counts changed")
    same(report["by_family"],dict(families),"Case family counts changed")
    same(report["linux_oracle_calls"],oracle_count,"Linux oracle count changed")
    same(report["refused_calls"],refused,"Shape refusal count changed")
    protected=verify_protected(report["protected"],Path(report["build_report"]["path"]),report["python"]["path"])
    same(report["protected_calls"],sum(protected.values()),"Protected count changed")
    same(report["subject_calls"],sum(counts.values())+sum(protected.values()),"Subject count changed")
    verify_controls(report["controls"],abi["exports"])
    for name,row in report["artifacts"].items():
        path=Path(name)
        native.require(not path.is_absolute() and ".." not in path.parts,"Invalid artifact path")
        same(identity(output/path),row,"Changed acquisition artifact")
    return dict(status="PASS",saved_ordinary_calls=sum(counts.values()),saved_protected_calls=sum(protected.values()),
                saved_linux_oracle_calls=oracle_count,saved_incorrect_calls=len(report["controls"]),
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
        oracle,oracle_address,oracle_text,reference=linux_reference(output/"linux-reference")
        report["linux_reference"]=reference
        counts=Counter();families=Counter();oracle_count=refused=0
        journal=output/"observations.jsonl.gz"
        with gzip.open(journal,"xt",encoding="utf-8") as stream:
            for index,case in enumerate(catalog.cases()):
                root=Buffer(case["payload"],case["alignment"])
                before=root.complete();loaded.check()
                actual=loaded[case["name"]](root.address,root.length,case["offset"],case["count"])
                after=root.complete();loaded.check()
                reference_row=None
                expected_code,_=catalog.expected(case["name"],case["payload"],case["offset"],case["count"])
                if expected_code!=catalog.INVALID:
                    copy=Buffer(case["payload"],case["alignment"])
                    original=copy.complete()
                    fn=getattr(oracle,ORACLE_NAMES[catalog.NAMES.index(case["name"])])
                    code=fn(copy.address+case["offset"],case["count"])
                    reference_row=dict(result=code,before_hex=original.hex(),after_hex=copy.complete().hex())
                    oracle_count+=1
                row=dict(index=index,**public_case(case),result=actual,before_hex=before.hex(),
                         after_hex=after.hex(),linux=reference_row)
                stream.write(encoded(row)+"\n");stream.flush()
                same(row,expected_row(index,case),"Ordinary HIA/Linux/model discrepancy at "+str(index))
                counts[case["name"]]+=1;families[case["label"]]+=1;refused+=actual==catalog.INVALID
        same(C.string_at(oracle_address,len(oracle_text)).hex(),oracle_text.hex(),"Linux loaded text changed")
        loaded.check()
        report["journal"]=identity(journal)
        trace=output/"protected.jsonl.gz"
        argv=[str(Path(sys.executable).resolve()),"-I","-S","-B",str(Path(__file__).resolve()),
              "--protected-worker",str(build_path),"--trace",str(trace)]
        process=subprocess.run(argv,capture_output=True,timeout=180)
        (output/"protected.stdout").write_bytes(process.stdout)
        (output/"protected.stderr").write_bytes(process.stderr)
        receipt=dict(argv=argv,exit_code=process.returncode,stdout=identity(output/"protected.stdout"),
                     stderr=identity(output/"protected.stderr"),trace=identity(trace) if trace.exists() else None)
        saved(output/"protected-process.json",receipt)
        protected=verify_protected(receipt,build_path,str(Path(sys.executable).resolve()))
        report.update(ordinary_calls=sum(counts.values()),by_export=dict(counts),by_family=dict(families),
                      linux_oracle_calls=oracle_count,refused_calls=refused,protected=receipt,
                      protected_calls=sum(protected.values()),subject_calls=sum(counts.values())+sum(protected.values()))
        report["controls"]=controls(output,args.core_compiler,args.disjoint_compiler_dir,abi["exports"])
        same(report["inputs"],inputs(),"Inputs changed during qualification")
        report["artifacts"]=artifacts(output)
        report["status"]="PASS"
        answer=verify_report(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:saved(output/"report.json",report)
    print(encoded(answer))
def replay(report_path,output):
    output.mkdir(parents=True,exist_ok=False)
    decoder=Path(native.trusted_decoder()["path"]).resolve()
    observations={"decoder_processes":[],"blocked_execution_probes":0}
    def hook(event,args):
        if event=="subprocess.Popen":
            executable=Path(args[0]).resolve()
            if executable!=decoder:raise PermissionError("Saved replay allows only the pinned static decoder")
            observations["decoder_processes"].append(list(args[1]))
        elif event.startswith("os.exec") or event.startswith("os.spawn") or event in ("os.posix_spawn","os.system"):
            raise PermissionError("Saved replay blocks execution")
        elif event in ("ctypes.dlopen","ctypes.dlsym"):
            raise PermissionError("Saved replay blocks native library loading")
    sys.addaudithook(hook)
    try:
        for probe in (lambda:C.CDLL("never-load-sort-replay.so"),
                      lambda:subprocess.run([sys.executable,"-c","raise SystemExit(99)"],check=False)):
            try:probe()
            except PermissionError:observations["blocked_execution_probes"]+=1
            else:raise ValueError("Execution blocker did not reject probe")
        result=verify_report(strict(report_path.read_bytes()))
        same(observations["blocked_execution_probes"],2,"Missing execution refusal probes")
        same(len(observations["decoder_processes"]),4,"Unexpected static decoder call count")
        result.update(schema="heptakernel.linux-sort-words-replay.v1",input=identity(report_path),
                      execution_guard=observations,scope=SCOPE)
    except BaseException as error:
        result=dict(schema="heptakernel.linux-sort-words-replay.v1",status="FAIL",error=repr(error),
                    input=identity(report_path),execution_guard=observations,scope=SCOPE)
        raise
    finally:saved(output/"report.json",result)
    print(encoded({k:v for k,v in result.items() if k not in ("execution_guard","input","scope")}))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("core-compiler","disjoint-compiler-dir","output","build-report","verify-only","protected-worker","trace"):
        p.add_argument("--"+name,type=Path)
    args=p.parse_args()
    if args.protected_worker:
        native.require(args.trace is not None,"Protected worker requires --trace")
        return protected_worker(args.protected_worker.resolve(),args.trace.resolve())
    native.require(args.output is not None,"A fresh output is required")
    if args.verify_only:
        native.require(args.core_compiler is None and args.disjoint_compiler_dir is None and args.build_report is None,
                       "Saved replay does not accept substitute compilation inputs")
        return replay(args.verify_only.resolve(),args.output.resolve())
    native.require(args.core_compiler is not None and args.disjoint_compiler_dir is not None,"Original qualified compilers are required")
    campaign(args)
if __name__=="__main__":main()
