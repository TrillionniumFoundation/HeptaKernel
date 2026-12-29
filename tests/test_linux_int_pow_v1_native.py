#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary HIA u64 integer power against fixed original Linux C."""
from __future__ import annotations
import argparse, ast
from collections import Counter
import ctypes as C
import gzip, hashlib, json
from pathlib import Path
import shutil, subprocess, sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_linux_int_pow_v1 as author
import linux_int_pow_v1_cases as catalog
import hia_primitives_native as native
SCHEMA="heptakernel.linux-int-pow-native.v1"
LOCK=ROOT/"compatibility/native-linux-int-pow-v1-linux-source-lock.json"
REF=ROOT/"tests/linux_reference/int_pow_v1_locked"
SHIM=ROOT/"tests/linux_reference/int_pow_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/int_pow_v1.c"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
ORACLE_NAMES=("reference_linux_int_pow_v1",)
MASK64=(1<<64)-1
SCOPE=dict(scalar_argument_words=2,input_buffers=0,buffer_root_bytes=0,guard_bytes=0,
           protected_calls=0,guest_calls=0,default_runtime_adopted=False,
           physical_memory_operations=False,original_C_userspace_only=True,
           full_linux_acceptance="HOLD")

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
           Path(native.__file__).resolve(),author.SOURCE,author.ABI,LOCK,WRAPPER,
           ROOT/"tests/replay_linux_int_pow_v1.py",ROOT/"tools/linux_int_pow_v1.mk"}
    paths.update(REF.rglob("*"));paths.update(SHIM.rglob("*"))
    paths.update((ROOT/"compatibility").glob("hia*-lock.json"))
    paths.add(ROOT/"compatibility/disk-init-boot-stack-abi.json")
    paths.add(ROOT/"src/hia_view_prelink.hepta")
    pending=[p for p in paths if p.suffix==".py" and p.is_file()];visited=set()
    while pending:
        path=pending.pop()
        if path in visited:continue
        visited.add(path);tree=ast.parse(path.read_text());names=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):names.extend(a.name.split(".")[0] for a in node.names)
            if isinstance(node,ast.ImportFrom) and node.module:names.append(node.module.split(".")[0])
        for name in names:
            for folder in (ROOT/"tests",ROOT/"tools"):
                candidate=folder/(name+".py")
                if candidate.is_file() and candidate not in visited:
                    paths.add(candidate);pending.append(candidate)
    return {str(p.resolve().relative_to(ROOT)):identity(p) for p in sorted(paths) if p.is_file()}
def literal_checks():
    return catalog.literal_checks() if hasattr(catalog,"literal_checks") else {}
def public_case(case,control=False):
    names={"id","family","base","exponent"}
    allowed=names|({"variant","wrong_result"} if control else set())
    native.require(type(case) is dict and set(case)==allowed,"Unexpected scalar case fields")
    native.require(type(case["id"]) is str and case["id"] and type(case["family"]) is str,
                   "Scalar case ID and family must be exact strings")
    for name in ("base","exponent"):
        native.require(type(case[name]) is int and 0<=case[name]<=MASK64,"Exact raw u64 argument required")
    return {name:case[name] for name in ("id","family","base","exponent")}
def model(case):
    value=catalog.expected(case["base"],case["exponent"])
    native.require(type(value) is int and 0<=value<=MASK64,"Independent model did not return u64")
    return value
def verify_observation(row,index,case):
    wanted=model(case)
    same(row,dict(index=index,**public_case(case),model=wanted,result=wanted,
                  linux=dict(result=wanted)),"Actual scalar result, raw inputs, model or call order differs")
    return wanted
def reference_files():
    lock=strict(LOCK.read_bytes())
    same(lock["commit"],LINUX_COMMIT,"Wrong Linux commit")
    same(lock["repository"],"gregkh/linux","Wrong Linux repository")
    originals={}
    for row in lock["files"]:
        name=row["upstream_path"];path=ROOT/row["local_path"]
        native.require(type(name) is str and not Path(name).is_absolute() and
                       all(part not in ("",".","..") for part in name.split("/")),
                       "Invalid fixed Linux path")
        native.require(path.resolve()==(REF/name).resolve(),"Wrong original Linux source location")
        native.require(name not in originals,"Duplicate fixed Linux source")
        raw=path.read_bytes()
        same(len(raw),row["bytes"],"Wrong Linux source length")
        same(native.sha(raw),row["sha256"],"Wrong Linux source SHA256")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
             row["git_blob"],"Wrong Linux source Git identity")
        originals[name]=raw
    native.require("lib/math/int_pow.c" in originals,"Missing complete original int_pow.c")
    same(lock["compiled_originals"],["lib/math/int_pow.c"],"Wrong compiled-original set")
    same(lock["host_environment"],dict(CHAR_BIT=8,unsigned_int_bits=32,u64_bits=64),
         "Wrong scalar C host widths")
    expected_shims={str(path.relative_to(ROOT)):path for path in
                    (SHIM/"linux/types.h",SHIM/"linux/math.h",SHIM/"linux/export.h")}
    same({row["local_path"] for row in lock["host_shims"]}==set(expected_shims),True,
         "Wrong shim inventory")
    same(len(lock["host_shims"]),3,"Duplicate shim record")
    for row in [lock["host_wrapper"],*lock["host_shims"]]:
        path=ROOT/row["local_path"];raw=path.read_bytes()
        same(len(raw),row["bytes"],"Host reference size differs from source lock")
        same(native.sha(raw),row["sha256"],"Host reference SHA differs from source lock")
    same(lock["host_wrapper"]["local_path"],str(WRAPPER.relative_to(ROOT)),"Wrong C wrapper")
    same(lock["host_wrapper"]["export"],ORACLE_NAMES[0],"Wrong C wrapper export")
    same(lock["shim_include_directory"],str(SHIM.relative_to(ROOT)),"Wrong shim include root")
    return {"int_pow_v1_locked/lib/math/int_pow.c":originals["lib/math/int_pow.c"],
            "include/linux/types.h":(SHIM/"linux/types.h").read_bytes(),
            "include/linux/export.h":(SHIM/"linux/export.h").read_bytes(),
            "include/linux/math.h":(SHIM/"linux/math.h").read_bytes(),
            "oracle.c":WRAPPER.read_bytes()}
def reference_argv(compiler,output):
    return [str(compiler),"-std=gnu11","-O2","-fno-builtin","-fno-strict-aliasing",
            "-fno-stack-protector","-DCONFIG_64BIT=1","-nostdlib","-shared","-fPIC",
            "-Wl,--no-undefined","-Wl,-Bsymbolic","-Wl,--build-id=none","-Wl,-z,noexecstack",
            "-I"+str(output/"include"),"-o",str(output/"linux-int-pow.so"),
            str(output/"oracle.c")]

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
    receipt=dict(schema="heptakernel.linux-int-pow-host-oracle.v1",status="COMPILED" if process.returncode==0 and not process.stdout and not process.stderr else "FAIL",output=str(output),
                 upstream_commit=LINUX_COMMIT,argv=argv,exit_code=process.returncode,
                 compiler=identity(cc),files={name:identity(output/name) for name in files},
                 stdout=identity(output/"compile.stdout"),stderr=identity(output/"compile.stderr"))
    saved(output/"compile-receipt.json",receipt)
    native.require(process.returncode==0 and not process.stdout and not process.stderr,
                   "Pinned Linux source compilation failed")
    library=output/"linux-int-pow.so"
    parsed=native.inspect_oracle_library(library,ORACLE_NAMES)
    loaded=C.CDLL(str(library))
    for name in ORACLE_NAMES:
        fn=getattr(loaded,name);fn.argtypes=[C.c_uint64,C.c_uint64];fn.restype=C.c_uint64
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

def artifacts(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p!=output/"report.json"}

def c_check(address,text):
    same(C.string_at(address,len(text)).hex(),text.hex(),"Original Linux loaded complete text changed")
def invoke(events,counts,phase,index,entry,arguments,function):
    common=dict(phase=phase,index=index,entry=entry,arguments=list(arguments))
    events.write(encoded(dict(common,event="attempt"))+"\n");events.flush()
    result=int(function(*arguments))
    native.require(0<=result<=MASK64,"Actual scalar return outside u64")
    events.write(encoded(dict(common,event="return",result=result))+"\n");events.flush()
    counts[phase]+=1
    return result
def verify_control_observation(row,index,case):
    correct=model(case);wrong=case["wrong_result"]
    public=public_case(case,True)
    native.require(type(wrong) is int and 0<=wrong<=MASK64 and wrong!=correct,
                   "Incorrect implementation has no literal distinguishing witness")
    same(row,dict(index=index,variant=case["variant"],**public,model=correct,result=wrong,
                  linux=dict(result=correct),discrepancy_detected=True),
         "Incorrect implementation, original C, or distinguishing observation differs")
    return wrong
def controls(output,args,exports,reference,c_address,c_text,events,counts):
    specifications=list(catalog.controls())
    same([c["variant"] for c in specifications],
         ["initial-zero","no-exp-mask","multiply-add"],"Wrong incorrect implementation schedule")
    result=[]
    for index,case in enumerate(specifications):
        variant=case["variant"];directory=output/"controls"/variant
        directory.mkdir(parents=True,exist_ok=False)
        source=directory/"incorrect.hepta";source.write_bytes(author.generate(variant))
        build=native.build(directory/"build",source,exports,
                           args.core_compiler,args.disjoint_compiler_dir)
        loaded=native.Loaded(build);record=load_record(loaded,directory,"hia")
        function=loaded[author.EXPORT];function.argtypes=[C.c_uint64,C.c_uint64]
        function.restype=C.c_uint64
        public=public_case(case,True);arguments=[case["base"],case["exponent"]]
        loaded.check();c_check(c_address,c_text)
        actual=invoke(events,counts,"incorrect-HIA",index,author.EXPORT,arguments,function)
        actual_c=invoke(events,counts,"incorrect-Linux",index,ORACLE_NAMES[0],arguments,
                        getattr(reference,ORACLE_NAMES[0]))
        loaded.check();c_check(c_address,c_text)
        row=dict(index=index,variant=variant,**public,model=model(case),result=actual,
                 linux=dict(result=actual_c),discrepancy_detected=actual!=actual_c)
        observation=directory/"observation.json";saved(observation,row)
        verify_control_observation(row,index,case)
        finish_load(loaded,record,directory,"hia")
        result.append(dict(variant=variant,source=identity(source),
                           build=identity(directory/"build/report.json"),
                           loaded=record,observation=identity(observation)))
    return result
def verify_controls(rows,exports):
    specifications=list(catalog.controls())
    same(len(rows),3,"Incorrect implementation count differs")
    same([c["variant"] for c in specifications],
         ["initial-zero","no-exp-mask","multiply-add"],"Wrong incorrect implementation schedule")
    observations=[]
    for index,(row,case) in enumerate(zip(rows,specifications)):
        same(row["variant"],case["variant"],"Incorrect implementation order differs")
        for key in ("source","build","observation"):
            same(identity(row[key]["path"]),row[key],"Changed incorrect implementation artifact")
        same(Path(row["source"]["path"]).read_bytes().hex(),
             author.generate(case["variant"]).hex(),"Incorrect source is not deterministic variant")
        build=verify_build_reference(row["build"],exports,row["source"])
        native.verify_build(build)
        verify_load(row["loaded"],build)
        observed=strict(Path(row["observation"]["path"]).read_bytes())
        verify_control_observation(observed,index,case)
        observations.append(observed)
    return specifications,observations
def verify_event_pair(stream,phase,index,entry,arguments,result):
    common=dict(phase=phase,index=index,entry=entry,arguments=list(arguments))
    for event in (dict(common,event="attempt"),dict(common,event="return",result=result)):
        raw=stream.readline()
        native.require(bool(raw),"Missing actual call event")
        same(strict(raw),event,"Changed actual call event, full-width arguments or order")

def verify_build_reference(reference,exports,source):
    same(identity(reference["path"]),reference,"Build report identity changed")
    build=strict(Path(reference["path"]).read_bytes())
    same(build["source"],source,"Build source binding differs")
    same(build["exports"],exports,"Build exports differ")
    return build
def verify_ordinary_records(stream,events):
    count=0;families=Counter();seen=set()
    for index,case in enumerate(catalog.cases()):
        line=stream.readline();native.require(bool(line),"Missing ordinary observation")
        row=strict(line);wanted=verify_observation(row,index,case)
        native.require(case["id"] not in seen,"Duplicate case ID");seen.add(case["id"])
        arguments=[case["base"],case["exponent"]]
        verify_event_pair(events,"ordinary-HIA",index,author.EXPORT,arguments,wanted)
        verify_event_pair(events,"ordinary-Linux",index,ORACLE_NAMES[0],arguments,wanted)
        count+=1;families[case["family"]]+=1
    same(stream.read(),"","Trailing ordinary observations")
    native.require(count>0,"Empty ordinary schedule")
    return count,families

def verify_report(report):
    same(report["schema"],SCHEMA,"Wrong schema");same(report["status"],"PASS","Incomplete run")
    same(report["scope"],SCOPE,"Scope changed")
    same(report["literal_checks"],literal_checks(),"Literal checks changed")
    abi=contract();output=Path(report["output"])
    same(abi["exports"],{author.EXPORT:dict(parameters=[1,1],effects=8)},"Wrong scalar ABI")
    for name,row in report["inputs"].items():
        path=Path(name)
        native.require(not path.is_absolute() and all(part not in ("..",".","") for part in name.split("/")),
                       "Invalid source-relative path")
        same(identity(ROOT/path),row,"Source identity changed")
        same((output/"source-inputs"/path).read_bytes().hex(),(ROOT/path).read_bytes().hex(),
             "Source snapshot changed")
    same(report["inputs"],inputs(),"Source closure changed")
    same(identity(report["python"]["path"]),report["python"],"Python changed")
    build=verify_build_reference(report["build_report"],abi["exports"],identity(author.SOURCE))
    native.verify_build(build)
    verify_load(report["loaded_subject"],build)
    verify_reference(report["linux_reference"])
    verify_load(report["loaded_linux"],report["linux_reference"])
    for name in ("journal","call_events"):
        same(identity(report[name]["path"]),report[name],"Changed original "+name)
    count=0;families=Counter();seen=set()
    with gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream, \
         gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as events:
        count,families=verify_ordinary_records(stream,events)
        specifications,observations=verify_controls(report["controls"],abi["exports"])
        for index,(case,row) in enumerate(zip(specifications,observations,strict=True)):
            arguments=[case["base"],case["exponent"]]
            verify_event_pair(events,"incorrect-HIA",index,author.EXPORT,arguments,row["result"])
            verify_event_pair(events,"incorrect-Linux",index,ORACLE_NAMES[0],arguments,row["linux"]["result"])
        same(events.read(),"","Trailing actual call events")
    same(report["ordinary_calls"],count,"Ordinary count changed")
    same(report["subject_calls"],count,"Subject count changed")
    same(report["protected_calls"],0,"Pure scalar scope has no protected calls")
    same(report["by_export"],{author.EXPORT:count},"Export counts changed")
    same(report["by_family"],dict(families),"Case families changed")
    same(report["incorrect_variant_calls"],3,"Incorrect implementation count changed")
    same(report["linux_oracle_calls"],count+3,"Original Linux count changed")
    same(report["phase_counts"],{"ordinary-HIA":count,"ordinary-Linux":count,
                                "incorrect-HIA":3,"incorrect-Linux":3},"Phase counts changed")
    same(report["actual_call_events"],4*(count+3),"Actual event count changed")
    same(report["artifacts"],artifacts(output),"Artifact inventory changed")
    return dict(status="PASS",saved_ordinary_calls=count,saved_protected_calls=0,
                saved_linux_oracle_calls=count+3,saved_incorrect_calls=3,
                saved_actual_call_events=4*(count+3),static_builds_recomputed=4,
                new_subject_calls=0,new_linux_oracle_calls=0,new_compiler_calls=0,new_library_loads=0)
def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    abi=contract()
    same(abi["exports"],{author.EXPORT:dict(parameters=[1,1],effects=8)},"Wrong scalar ABI")
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),scope=SCOPE,
                python=identity(sys.executable),literal_checks=literal_checks())
    try:
        if args.build_report:
            build_path=args.build_report.resolve();build=strict(build_path.read_bytes())
            same(build["source"],identity(author.SOURCE),"Wrong existing source")
            same(build["exports"],abi["exports"],"Wrong existing exports")
            native.verify_build(build)
        else:
            build=native.build(output/"build",author.SOURCE,abi["exports"],
                               args.core_compiler,args.disjoint_compiler_dir)
            build_path=output/"build/report.json"
        report["build_report"]=identity(build_path)
        report["inputs"]=source_snapshot(output)
        loaded=native.Loaded(build)
        subject_load=load_record(loaded,output,"loaded-subject")
        function=loaded[author.EXPORT]
        function.argtypes=[C.c_uint64,C.c_uint64];function.restype=C.c_uint64
        oracle,c_address,c_text,reference=linux_reference(output/"linux-reference")
        report["linux_reference"]=reference
        c_before=output/"loaded-linux.before.text";c_before.write_bytes(C.string_at(c_address,len(c_text)))
        counts=Counter();families=Counter();count=0;seen=set()
        journal=output/"observations.jsonl.gz";event_path=output/"call-events.jsonl.gz"
        with gzip.open(journal,"xt",encoding="utf-8") as stream, \
             gzip.open(event_path,"xt",encoding="utf-8") as events:
            for index,case in enumerate(catalog.cases()):
                public=public_case(case)
                native.require(case["id"] not in seen,"Duplicate case ID");seen.add(case["id"])
                arguments=[case["base"],case["exponent"]]
                loaded.check();c_check(c_address,c_text)
                actual=invoke(events,counts,"ordinary-HIA",index,author.EXPORT,arguments,function)
                actual_c=invoke(events,counts,"ordinary-Linux",index,ORACLE_NAMES[0],arguments,
                                getattr(oracle,ORACLE_NAMES[0]))
                loaded.check();c_check(c_address,c_text)
                row=dict(index=index,**public,model=model(case),result=actual,linux=dict(result=actual_c))
                stream.write(encoded(row)+"\n");stream.flush()
                verify_observation(row,index,case)
                count+=1;families[case["family"]]+=1
            native.require(count>0,"Empty ordinary schedule")
            report["controls"]=controls(output,args,abi["exports"],oracle,c_address,c_text,events,counts)
        report.update(journal=identity(journal),call_events=identity(event_path),
                      ordinary_calls=count,subject_calls=count,protected_calls=0,by_export={author.EXPORT:count},
                      by_family=dict(families),incorrect_variant_calls=3,
                      linux_oracle_calls=count+3,phase_counts=dict(counts),
                      actual_call_events=2*sum(counts.values()))
        finish_load(loaded,subject_load,output,"loaded-subject");report["loaded_subject"]=subject_load
        c_check(c_address,c_text)
        c_after=output/"loaded-linux.after.text";c_after.write_bytes(C.string_at(c_address,len(c_text)))
        report["loaded_linux"]=dict(library=reference["library"],load_address=c_address,
                                   before=identity(c_before),after=identity(c_after))
        same(report["inputs"],inputs(),"Inputs changed during qualification")
        report["artifacts"]=artifacts(output);report["status"]="PASS"
        answer=verify_report(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:saved(output/"report.json",report)
    print(encoded(answer))
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",type=Path,required=True)
    parser.add_argument("--disjoint-compiler-dir",type=Path,required=True)
    parser.add_argument("--build-report",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    campaign(parser.parse_args())
if __name__=="__main__":main()
