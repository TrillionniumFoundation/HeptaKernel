#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify fixed original-C string-token sources without compiler or target execution."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions must remain enabled")
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-string-token-v1-host-reference-lock.json"
SOURCE_LOCK=ROOT/"compatibility/native-linux-string-token-v1-linux-source-lock.json"
LOCK_SHA256="122b77acabc901df8c021344f1716d8bcab8aba870d4ba055d5c4728ce4abddc"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
SOURCE_COMMIT="724cabd0fac82ddce130a59295d044612ff9389b"
EXPORTS=("reference_linux_strnchrnul_v1","reference_linux_strsep_v1",
         "reference_linux_string_token_observations_v1")
FLAGS=["-std=gnu11","-O2","-funsigned-char","-fno-builtin","-fno-inline",
 "-fno-strict-aliasing","-fno-tree-loop-distribute-patterns","-fno-tree-vectorize",
 "-fno-tree-slp-vectorize","-fno-stack-protector","-fvisibility=hidden",
 "-ffunction-sections","-fdata-sections","-Werror=implicit-function-declaration",
 "-nostdinc","-nostdlib","-shared","-fPIC","-Wl,--gc-sections","-Wl,--no-undefined",
 "-Wl,-Bsymbolic","-Wl,--build-id=none","-Wl,-z,noexecstack"]
ENVIRONMENT={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
SUFFIX=["-MD","-MF","{output}/oracle.d","-MT","heptakernel-string-token-reference",
 "-I{output}/include","-o","{output}/linux-string-token.so","{output}/oracle.c"]
REGIONS=(("strchr",6794,120),("strnchrnul",7747,123),
         ("strpbrk",10060,166),("strsep",10663,195))
PROTOTYPES=("extern char * strchr(const char *,int);\n",
 "extern char * strnchrnul(const char *, size_t, int);\n",
 "extern char * strpbrk(const char *,const char *);\n",
 "extern char * strsep(char **,const char *);\n")
EXPECTED_LAYOUT=tuple(sorted(["oracle.c"]+
 ["include/linux/"+n+".h" for n in ("types","compiler","string")]+
 ["include/original_regions/"+n+".inc" for n,_,_ in REGIONS]))
OBSERVATIONS=dict(low32="Original top-level target entries after required-read admission.",
 high32=0,volatile_u32=True,reset_per_wrapper=True,
 increment_immediately_before_target=True,serial_wrapper_getter_required=True,
 warning_counter=False,thread_safety_claimed=False)
NULL_CONTRACT=dict(actual_original_call=True,source_reads=0,delimiter_reads=0,
 cursor_reads=8,cursor_stores_when_actual_local_remains_null=0,
 unexpected_actual_local_change_published=True,actual_return_converted_independently=True)
def require(condition,message):
    if not condition:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def strict(raw):
    def pairs(items):
        result={}
        for key,value in items:
            require(key not in result,"Duplicate JSON key")
            result[key]=value
        return result
    def nonfinite(value):raise ValueError("Nonfinite JSON value")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=nonfinite)
def canonical(name):
    require(type(name) is str and name and "\\" not in name and
            not PurePosixPath(name).is_absolute() and
            all(p not in ("",".","..") for p in name.split("/")),"Noncanonical relative path")
    return name
def relative(name):
    canonical(name);path=ROOT
    for part in name.split("/"):
        path=path/part
        require(not path.is_symlink(),"Symlink in fixed input path")
    return path
def identity(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def check(row):
    require(set(row)=={"local_path","bytes","sha256","git_blob"},"Unexpected identity fields")
    require(type(row["bytes"]) is int and row["bytes"]>=0,"Invalid byte size")
    raw=relative(row["local_path"]).read_bytes()
    require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and
            git_blob(raw)==row["git_blob"],"Changed fixed bytes: "+row["local_path"])
    return raw
def local_identity(row):
    return {k:row[k] for k in ("local_path","bytes","sha256","git_blob")}
def include_closure(files):
    pending=["oracle.c"];seen=set();edges=[]
    pattern=re.compile(rb'^[ \t]*#[ \t]*include[ \t]*([<"])([^>"\r\n]+)[>"][ \t]*$')
    while pending:
        name=pending.pop()
        if name in seen:continue
        require(name in files,"Unplanned compiler input")
        seen.add(name)
        for line in files[name].splitlines():
            require(not re.match(rb'^[ \t]*#[ \t]*(include_next|import)\b',line),
                    "Unsupported include directive")
            if not re.match(rb'^[ \t]*#[ \t]*include\b',line):continue
            match=pattern.fullmatch(line)
            require(match is not None,"Every include must be a literal full line")
            opening,token=match.groups();token=token.decode("ascii");canonical(token)
            candidates=[]
            if opening==b'"':
                candidates.append(str(PurePosixPath(name).parent/token))
            candidates.append("include/"+token)
            found=[target for target in dict.fromkeys(candidates) if target in files]
            require(len(found)==1,"Ambiguous or absent include: "+name+" -> "+token)
            edges.append(dict(source=name,include=token,target=found[0]))
            pending.append(found[0])
    require(seen==set(files),"Orphan staged compiler inputs")
    return sorted(edges,key=lambda r:(r["source"],r["include"],r["target"]))
def reference_files():
    raw=LOCK.read_bytes()
    require(sha(raw)==LOCK_SHA256,"Complete fixed host lock changed")
    host=strict(raw)
    require(host["schema"]=="heptakernel.linux-string-token-host-reference-lock.v1","Wrong schema")
    require(host["repository"]=="gregkh/linux" and host["commit"]==LINUX_COMMIT and
            host["source_commit"]==SOURCE_COMMIT,"Wrong source revision")
    lock=strict(check(host["source_lock"]))
    require(lock==strict(SOURCE_LOCK.read_bytes()) and
            lock["schema"]=="heptakernel.linux-string-token-source-lock.v1" and
            lock["repository"]=="gregkh/linux" and lock["commit"]==LINUX_COMMIT,
            "Wrong frozen original source lock")
    require(len(host["published_inputs"])==13 and
            len({r["local_path"] for r in host["published_inputs"]})==13,"Thirteen distinct source inputs required")
    for row in host["published_inputs"]:check(row)
    check(host["abi"]);check(host["independent_model"])
    require(host["complete_original_file_inventory"]==lock["files"],"Changed complete original inventory")
    originals={}
    for row in lock["files"]:
        path=row["upstream_path"]
        require(row["local_path"]=="tests/linux_reference/string_token_v1_locked/"+path,
                "Wrong original local path")
        originals[path]=check(local_identity(row))
    require(set(originals)=={"lib/string.c","include/linux/string.h",
            "lib/bitmap-str.c","block/partitions/cmdline.c"},"Wrong complete original parents")
    require(host["compiled_originals"]==[] and host["compiled_original_headers"]==[] and
            host["whole_string_translation_unit_compiled"] is False and
            host["whole_original_public_header_compiled"] is False,"Wrong whole-unit claims")
    parent_row=next(r for r in lock["files"] if r["upstream_path"]=="lib/string.c")
    parent=originals["lib/string.c"];regions={}
    require(len(host["compiled_regions"])==4 and len(lock["exact_function_regions"])==4,
            "Four complete regions required")
    for row,source,(name,offset,size) in zip(host["compiled_regions"],lock["exact_function_regions"],REGIONS,strict=True):
        require(set(row)=={"function","source","byte_offset","bytes","sha256","git_blob","compiled_file"},
                "Unexpected region fields")
        region=parent[offset:offset+size]
        require(row["function"]==source["function"]==name and
                row["source"]==local_identity(parent_row) and
                row["byte_offset"]==source["byte_offset"]==offset and
                row["bytes"]==source["bytes"]==size and
                row["sha256"]==source["sha256"]==sha(region) and
                row["git_blob"]==source["git_blob"]==git_blob(region),"Changed exact original region")
        require(source["upstream_path"]=="lib/string.c","Wrong region parent")
        require(row["compiled_file"]["local_path"]==
                "tests/linux_reference/string_token_v1_shim/original_regions/"+name+".inc",
                "Wrong extracted compile path")
        require(check(row["compiled_file"])==region,"Original function bytes changed")
        regions[name]=region
    prototype=host["prototype_evidence"]
    header_row=next(r for r in lock["files"] if r["upstream_path"]=="include/linux/string.h")
    require(prototype["source"]==local_identity(header_row) and
            prototype["whole_header_compiled"] is False and len(prototype["declarations"])==4,
            "Wrong prototype evidence")
    header=originals["include/linux/string.h"];prototype_bytes=b""
    for row,text in zip(prototype["declarations"],PROTOTYPES,strict=True):
        encoded=text.encode("ascii")
        require(set(row)=={"text","byte_offset","bytes","sha256","git_blob"},"Wrong prototype fields")
        require(row["text"]==text and header.count(encoded)==1 and
                row["byte_offset"]==header.index(encoded) and row["bytes"]==len(encoded) and
                row["sha256"]==sha(encoded) and row["git_blob"]==git_blob(encoded),
                "Original public declaration changed")
        prototype_bytes+=encoded
    require(sorted(host["host_shims"])==["compiler","string","types"],"Wrong shim set")
    files={"oracle.c":check(host["wrapper"])}
    for name,row in host["host_shims"].items():
        require(row["local_path"]=="tests/linux_reference/string_token_v1_shim/linux/"+name+".h",
                "Wrong shim path")
        files["include/linux/"+name+".h"]=check(row)
    require(b'#pragma GCC visibility push(hidden)\n'+prototype_bytes+
            b'#pragma GCC visibility pop\n' in files["include/linux/string.h"],
            "Compiled declaration lines differ from original")
    for name,region in regions.items():files["include/original_regions/"+name+".inc"]=region
    require(tuple(sorted(files))==EXPECTED_LAYOUT==tuple(sorted(host["compile_input_layout"])),
            "Wrong eight-input compiler layout")
    for name,row in host["compile_input_layout"].items():
        require(check(row)==files[name],"Changed staged compiler input")
    edges=include_closure(files)
    require(len(edges)==7 and edges==host["lexical_include_edges"],"Changed seven-edge include closure")
    require(host["required_actual_C_dependency_files"]==list(EXPECTED_LAYOUT),
            "Actual compiler dependency gate must remain exact")
    require(len(host["fixture_sources"])==11 and
            len({r["local_path"] for r in host["fixture_sources"]})==11,
            "Wrong non-cyclic fixture inventory")
    for row in host["fixture_sources"]:check(row)
    require(host["compile_environment"]==ENVIRONMENT and
            host["required_compile_flags"]==FLAGS and host["compile_recipe_suffix"]==SUFFIX,
            "Changed compile recipe")
    require(host["expected_exports"]==list(EXPORTS) and host["expected_undefined_imports"]==[] and
            host["register_words"]==dict(zip(EXPORTS,(4,6,0),strict=True)),"Wrong export contract")
    require(host["wrapper_observations"]==OBSERVATIONS and host["null_cursor_contract"]==NULL_CONTRACT,
            "Changed original-call or no-store observation contract")
    require(host["original_strsep_mutates_actual_source_root"] is True and
            host["admission_writes_mutable_roots"] is False and
            host["per_original_C_load_store_trace_claimed"] is False,"Changed reference scope")
    require(host["qualification_stage"]=="SOURCE_ONLY" and host["compiler_calls"]==0 and
            host["native_calls"]==0 and host["original_C_calls"]==0 and
            host["actual_compiler_dependencies_observed"] is False and
            host["default_runtime_adopted"] is False and host["full_linux_acceptance"]=="HOLD",
            "Source preparation must not claim native qualification")
    return files,host
def source_report():
    files,host=reference_files()
    return dict(schema="heptakernel.string-token-host-source-check.v1",status="PASS_SOURCE_ONLY",
        host_lock=identity(LOCK),source_lock=identity(SOURCE_LOCK),checker=identity(Path(__file__)),
        copied_published_input_count=13,planned_compiler_dependency_files=len(files),
        planned_compile_inputs={name:dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
          for name,raw in sorted(files.items())},
        lexical_include_edges=host["lexical_include_edges"],complete_original_parents=4,
        exact_original_function_regions=4,exact_public_declarations=4,
        compiled_whole_original_units=[],compiled_whole_original_headers=[],
        expected_exports=list(EXPORTS),expected_undefined_imports=[],
        null_cursor_contract=NULL_CONTRACT,wrapper_observations=OBSERVATIONS,
        actual_compiler_dependencies_observed=False,compiler_calls=0,subject_library_loads=0,
        native_calls=0,original_C_calls=0,guest_calls=0,default_runtime_adopted=False,
        full_linux_acceptance="HOLD")
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path)
    args=parser.parse_args();report=source_report()
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        with args.report.open("xb") as out:
            out.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8"))
    print(json.dumps({k:report[k] for k in ("status","host_lock","checker",
        "planned_compiler_dependency_files","exact_original_function_regions",
        "compiler_calls","native_calls","original_C_calls")},sort_keys=True))
if __name__=="__main__":main()
