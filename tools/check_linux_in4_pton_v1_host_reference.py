#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check fixed original-C IPv4 sources without compiling or calling any target."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions must remain enabled")
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-in4-pton-v1-host-reference-lock.json"
SOURCE_LOCK=ROOT/"compatibility/native-linux-in4-pton-v1-linux-source-lock.json"
LOCK_SHA256="75ffb4408eb3534fff254f7a824406992d6cd5c243b355a80b01d8fa04bad2ba"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
SOURCE_COMMIT="1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20"
SOURCE_INVENTORY_SHA256="ca2401bea459c0f9ceed181ea80d35138fdc08707b13c53cd68a5cbeacd31cb9"
SOURCE_REPORT_SHA256="4c9342247f58bfc0537cf374468cb62e42e8f613a75f8fb10cd0c8d06e1c5bfa"
EXPORTS=("reference_linux_in4_pton_v1","reference_linux_in4_pton_observations_v1")
FLAGS=["-std=gnu11","-O2","-fsigned-char","-fno-strict-overflow","-fwrapv",
 "-fno-builtin","-fno-inline","-fno-strict-aliasing",
 "-fno-tree-loop-distribute-patterns","-fno-tree-vectorize","-fno-tree-slp-vectorize",
 "-fno-stack-protector","-fvisibility=hidden","-ffunction-sections","-fdata-sections",
 "-Werror=implicit-function-declaration","-nostdinc","-nostdlib","-shared","-fPIC",
 "-Wl,--gc-sections","-Wl,--no-undefined","-Wl,-Bsymbolic",
 "-Wl,--build-id=none","-Wl,-z,noexecstack"]
ENVIRONMENT={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
SUFFIX=["-MD","-MF","{output}/oracle.d","-MT","heptakernel-in4-pton-reference",
 "-I{output}/include","-o","{output}/linux-in4-pton.so","{output}/oracle.c"]
REGIONS=(
 ("xdigit2bin","net/core/utils.c",1989,368,"static inline int xdigit2bin("),
 ("in4_pton","net/core/utils.c",2885,860,"int in4_pton("),
 ("hex_to_bin","lib/hexdump.c",1653,226,"int hex_to_bin("),
 ("strlen","lib/string.c",8748,117,"size_t strlen("),
 ("memcpy","lib/string.c",13170,150,"void *memcpy("))
MACRO=("in6pton_macros","net/core/utils.c",1543,445)
PROTOTYPES=(
 ("inet","include/linux/inet.h",("extern int in4_pton(const char *src, int srclen, u8 *dst, int delim, const char **end);\n",)),
 ("hex","include/linux/hex.h",("extern int hex_to_bin(unsigned char ch);\n",)),
 ("string","include/linux/string.h",("extern __kernel_size_t strlen(const char *);\n",
                                    "extern void * memcpy(void *,const void *,__kernel_size_t);\n")))
EXPECTED_LAYOUT=tuple(sorted(["oracle.c"]+
 ["include/linux/"+name+".h" for name in ("types","compiler","inet","hex","string")]+
 ["include/original_regions/"+name+".inc" for name,_,_,_,_ in REGIONS]+
 ["include/original_regions/in6pton_macros.inc"]))
DONOR_FUNCTIONS=("require","sha","git_blob","strict","canonical","relative",
 "identity","check","local_identity","include_closure")
DONOR="tests/fixtures/linux_in4_pton_v1/host-source-checker-parent.py.txt"
FROZEN_INPUT_PATHS=tuple(sorted([
 "compatibility/native-linux-in4-pton-v1-abi.json",
 "compatibility/native-linux-in4-pton-v1-linux-source-lock.json",
 "docs/native-linux-in4-pton-v1.md","src/linux_in4_pton_v1.hepta",
 "tests/fixtures/linux_in4_pton_v1/source-interpreter-parent.py.txt",
 "tests/fixtures/linux_in4_pton_v1/typed-author-parent.py.txt",
 "tests/linux_in4_pton_v1_cases.py","tests/linux_in4_pton_v1_source_eval.py",
 "tools/author_linux_in4_pton_v1.py"]+
 ["tests/linux_reference/in4_pton_v1_locked/"+name for name in
  ("net/core/utils.c","lib/hexdump.c","lib/string.c","include/linux/inet.h",
   "include/linux/hex.h","include/linux/string.h")]))
OBSERVATIONS=dict(low32="Actual top-level in4_pton entries after required-read admission.",
 high32=0,volatile_u32=True,reset_per_wrapper=True,
 increment_immediately_before_target=True,serial_wrapper_getter_required=True,
 warning_counter=False,thread_safety_claimed=False)
PACKET=dict(result_bytes=12,source_and_result_physically_disjoint=True,
 first_result_read_after_all_required_source_reads_admitted=True,
 original_dst_is_actual_result_root=True,original_status_observed_directly=True,
 initial_end_from_all_eight_prior_result_bytes=True,
 initial_end_pointer_is_opaque_and_never_dereferenced=True,
 actual_original_end_converted_independently=True,
 actual_end_published_on_original_success_and_failure=True,
 adapter_refusal_preserves_complete_result=True,
 admission_writes_mutable_roots=False,per_original_C_load_store_trace_claimed=False)
INTS=dict(raw_arguments_preserved_as_full_u64=True,
 canonical_ranges=[[0,2147483647],[18446744071562067968,18446744073709551615]],
 raw_to_int_only_after_canonical_admission=True,
 decode_negative="-1 - (int)(UINT64_MAX - raw)",
 negative_srclen_requires_resident_first_NUL=True,
 original_receives_unchanged_negative_srclen=True,
 nonnegative_srclen_virtual_NUL=True,
 source_length_maximum=2147483647,plain_char_signed=True,int_bits=32,
 signed_overflow_semantics="Two's-complement wrapping under -fwrapv.",
 delimiter_uses_exact_signed_char_promotion=True)
POINTERS=dict(pointer_bits=64,uintptr_bits=64,LP64=True,
 widths_and_scalar_conversions_have_static_assertions=True,
 static_assertions_have_been_compiled=False,
 flat_unsigned_pointer_integer_roundtrip="Required fixed-host implementation assumption; widths alone do not prove it.",
 arbitrary_initial_end_address_never_dereferenced=True,
 returned_end_offset_uses_unsigned_address_subtraction=True,
 subtraction_between_C_pointers_not_used=True,
 little_endian_packet_encoding_independent_of_host_endian=True)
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
def function_bytes(raw,name):
    text=raw.decode("utf-8");nodes=ast.parse(text).body
    hits=[node for node in nodes if isinstance(node,ast.FunctionDef) and node.name==name]
    require(len(hits)==1,"Exactly one donor function definition required: "+name)
    node=hits[0]
    require(not node.decorator_list,"Unexpected donor decorator")
    return b"".join(raw.splitlines(keepends=True)[node.lineno-1:node.end_lineno])
def reference_files():
    raw=LOCK.read_bytes()
    require(sha(raw)==LOCK_SHA256,"Complete fixed host lock changed")
    host=strict(raw)
    require(host["schema"]=="heptakernel.linux-in4-pton-host-reference-lock.v1" and
            host["repository"]=="gregkh/linux" and host["commit"]==LINUX_COMMIT and
            host["source_commit"]==SOURCE_COMMIT,
            "Wrong fixed original revision")
    provenance=host["snapshot_provenance"]
    require(provenance["source_inventory"]["sha256"]==SOURCE_INVENTORY_SHA256 and
            provenance["source_inventory"]["bytes"]==7166 and
            provenance["source_evaluation_report"]["sha256"]==SOURCE_REPORT_SHA256 and
            provenance["source_evaluation_report"]["bytes"]==5415 and
            provenance["snapshot_kind"]=="independent-fixed-input-snapshot-without-git" and
            provenance["prior_source_evaluation_reexecuted"] is False,
            "Wrong fixed input provenance")
    rows=host["frozen_source_inputs"]
    require(len(rows)==15 and tuple(sorted(r["local_path"] for r in rows))==FROZEN_INPUT_PATHS,
            "Fifteen distinct frozen source inputs required")
    for row in rows:check(row)
    lock=strict(check(host["source_lock"]))
    require(lock==strict(SOURCE_LOCK.read_bytes()) and
            lock["schema"]=="heptakernel.linux-in4-pton-source-lock.v1" and
            lock["repository"]=="gregkh/linux" and lock["commit"]==LINUX_COMMIT,
            "Wrong frozen original source lock")
    abi=strict(check(host["abi"]));check(host["independent_model"])
    require(abi["exports"]=={"native_linux_in4_pton_v1":{"effects":14,"parameters":[6,7,1,1]}} and
            abi["register_words"]=={"native_linux_in4_pton_v1":6} and
            abi["result_view_bytes"]==12 and abi["maximum_source_length"]==2147483647,
            "Wrong frozen HIA ABI")
    require(host["complete_original_file_inventory"]==lock["files"],"Changed complete originals")
    originals={};original_rows={}
    for row in lock["files"]:
        name=row["upstream_path"]
        require(row["local_path"]=="tests/linux_reference/in4_pton_v1_locked/"+name,
                "Wrong fixed original path")
        require(name not in originals,"Repeated original path")
        originals[name]=check(local_identity(row));original_rows[name]=local_identity(row)
    require(set(originals)=={"net/core/utils.c","lib/hexdump.c","lib/string.c",
            "include/linux/inet.h","include/linux/hex.h","include/linux/string.h"},
            "Wrong six complete original parents")
    require(host["compiled_originals"]==[] and host["compiled_original_headers"]==[] and
            host["whole_original_translation_units_compiled"] is False and
            host["whole_original_public_headers_compiled"] is False,"Wrong whole-unit claims")
    require(len(host["compiled_regions"])==5,"Five complete function regions required")
    regions={}
    source_regions={(r["upstream_path"],r["signature"]):r for r in lock["exact_function_regions"]}
    require(len(source_regions)==4,"Wrong original source region inventory")
    for row,(name,parent,offset,size,signature) in zip(host["compiled_regions"],REGIONS,strict=True):
        require(set(row)=={"function","upstream_path","source","signature","byte_offset","bytes",
                          "sha256","git_blob","compiled_file"},"Unexpected region fields")
        region=originals[parent][offset:offset+size]
        require(row["function"]==name and row["upstream_path"]==parent and
                row["source"]==original_rows[parent] and row["signature"]==signature and
                row["byte_offset"]==offset and row["bytes"]==len(region)==size and
                row["sha256"]==sha(region) and row["git_blob"]==git_blob(region),
                "Changed complete original function region")
        require(region.startswith(signature.encode("ascii")) and region.endswith(b"}\n"),
                "Whole original function boundaries required")
        if name in ("xdigit2bin","in4_pton","hex_to_bin"):
            source=source_regions[(parent,signature)]
            require(all(row[k]==source[k] for k in
                        ("upstream_path","signature","byte_offset","bytes","sha256","git_blob")),
                    "Region differs from original source lock")
        require(row["compiled_file"]["local_path"]==
                "tests/linux_reference/in4_pton_v1_shim/original_regions/"+name+".inc",
                "Wrong exact-region compile path")
        require(check(row["compiled_file"])==region,"Original function bytes changed")
        regions[name]=region
    require(len(host["compiled_macro_blocks"])==1,"One exact macro block required")
    row=host["compiled_macro_blocks"][0]
    name,parent,offset,size=MACRO;macros=originals[parent][offset:offset+size]
    require(set(row)=={"name","upstream_path","source","byte_offset","bytes","sha256","git_blob","compiled_file"} and
            row["name"]==name and row["upstream_path"]==parent and row["source"]==original_rows[parent] and
            row["byte_offset"]==offset and row["bytes"]==len(macros)==size and
            row["sha256"]==sha(macros) and row["git_blob"]==git_blob(macros),
            "Changed exact classification macro block")
    require(macros.count(b"#define IN6PTON_")==10 and
            row["compiled_file"]["local_path"]==
            "tests/linux_reference/in4_pton_v1_shim/original_regions/in6pton_macros.inc" and
            check(row["compiled_file"])==macros,"Incomplete original macro bytes")
    regions["in6pton_macros"]=macros
    require(sorted(host["host_shims"])==["compiler","hex","inet","string","types"],"Wrong five shims")
    files={"oracle.c":check(host["wrapper"])}
    require(host["wrapper"]["local_path"]=="tests/linux_reference/in4_pton_v1.c","Wrong wrapper path")
    for name,row in host["host_shims"].items():
        require(row["local_path"]=="tests/linux_reference/in4_pton_v1_shim/linux/"+name+".h",
                "Wrong shim path")
        files["include/linux/"+name+".h"]=check(row)
    require(len(host["prototype_evidence"])==3,"Three public header sources required")
    for row,(shim,parent,declarations) in zip(host["prototype_evidence"],PROTOTYPES,strict=True):
        require(set(row)=={"shim","upstream_path","source","whole_header_compiled","declarations"} and
                row["shim"]==shim and row["upstream_path"]==parent and
                row["source"]==original_rows[parent] and row["whole_header_compiled"] is False,
                "Wrong public declaration provenance")
        require(len(row["declarations"])==len(declarations),"Wrong declaration count")
        joined=b""
        for item,text in zip(row["declarations"],declarations,strict=True):
            encoded=text.encode("ascii");parent_bytes=originals[parent]
            require(set(item)=={"text","byte_offset","bytes","sha256","git_blob"} and
                    item["text"]==text and parent_bytes.count(encoded)==1 and
                    item["byte_offset"]==parent_bytes.index(encoded) and item["bytes"]==len(encoded) and
                    item["sha256"]==sha(encoded) and item["git_blob"]==git_blob(encoded),
                    "Changed exact original declaration")
            joined+=encoded
        require(b"#pragma GCC visibility push(hidden)\n"+joined+
                b"#pragma GCC visibility pop\n" in files["include/linux/"+shim+".h"],
                "Compiled declarations differ from original header")
    for name,region in regions.items():files["include/original_regions/"+name+".inc"]=region
    require(tuple(sorted(files))==EXPECTED_LAYOUT==tuple(sorted(host["compile_input_layout"])),
            "Wrong twelve-input compiler layout")
    for name,row in host["compile_input_layout"].items():
        require(check(row)==files[name],"Changed staged compiler input")
    edges=include_closure(files)
    require(len(edges)==13 and edges==host["lexical_include_edges"],"Changed thirteen-edge include closure")
    require(host["required_actual_C_dependency_files"]==list(EXPECTED_LAYOUT),
            "Actual compiler dependency gate must remain exact")
    expected_fixture_paths={row["local_path"] for row in host["compile_input_layout"].values()}|{
        "tools/linux_in4_pton_v1_host_reference.mk",
        "docs/native-linux-in4-pton-v1-host-reference.md",DONOR}
    require(len(host["fixture_sources"])==15 and
            {r["local_path"] for r in host["fixture_sources"]}==expected_fixture_paths,
            "Wrong non-cyclic fixture inventory")
    for row in host["fixture_sources"]:check(row)
    donor=host["source_checker_donor"]
    require(donor["retained"]["local_path"]==DONOR and
            donor["retained"]["bytes"]==14164 and
            donor["retained"]["sha256"]=="fdb2521aae92419da3408ee2d9f8acf9a262a51131a4c7344c370002134fc47f",
            "Wrong reviewed checker donor")
    donor_bytes=check(donor["retained"]);our_bytes=Path(__file__).read_bytes()
    require(tuple(r["function"] for r in donor["unchanged_functions"])==DONOR_FUNCTIONS,
            "Wrong retained utility set")
    for row in donor["unchanged_functions"]:
        require(set(row)=={"function","bytes","sha256","git_blob"},"Wrong utility identity fields")
        original=function_bytes(donor_bytes,row["function"])
        actual=function_bytes(our_bytes,row["function"])
        require(actual==original and row["bytes"]==len(original) and
                row["sha256"]==sha(original) and row["git_blob"]==git_blob(original),
                "Changed audited source-checking utility")
    require(host["compile_environment"]==ENVIRONMENT and host["required_compile_flags"]==FLAGS and
            host["compile_recipe_suffix"]==SUFFIX,"Changed locked C recipe")
    require(host["expected_exports"]==list(EXPORTS) and host["expected_undefined_imports"]==[] and
            host["register_words"]==dict(zip(EXPORTS,(6,0),strict=True)),"Wrong C export contract")
    require(host["wrapper_observations"]==OBSERVATIONS and host["packet_observation"]==PACKET and
            host["signed_int_contract"]==INTS and host["pointer_representation_contract"]==POINTERS,
            "Changed actual-call or packet observation contract")
    require(host["qualification_stage"]=="SOURCE_ONLY" and host["compiler_calls"]==0 and
            host["native_calls"]==0 and host["original_C_calls"]==0 and
            host["source_interpreter_calls_in_this_preparation"]==0 and
            host["actual_compiler_dependencies_observed"] is False and
            host["default_runtime_adopted"] is False and host["full_linux_acceptance"]=="HOLD",
            "Source preparation must not claim C or native execution")
    return files,host
def source_report():
    files,host=reference_files()
    return dict(schema="heptakernel.in4-pton-host-source-check.v1",status="PASS_SOURCE_ONLY",
        host_lock=identity(LOCK),source_lock=identity(SOURCE_LOCK),checker=identity(Path(__file__)),
        frozen_source_input_count=15,new_fixture_file_count=17,complete_original_parents=6,
        exact_original_function_regions=5,exact_original_macro_blocks=1,exact_public_declarations=4,
        unchanged_checker_utilities=list(DONOR_FUNCTIONS),
        planned_compiler_dependency_files=len(files),
        planned_compile_inputs={name:dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
          for name,raw in sorted(files.items())},
        lexical_include_edges=host["lexical_include_edges"],compiled_whole_original_units=[],
        compiled_whole_original_headers=[],expected_exports=list(EXPORTS),
        expected_undefined_imports=[],wrapper_observations=OBSERVATIONS,packet_observation=PACKET,
        signed_int_contract=INTS,pointer_representation_contract=POINTERS,
        actual_compiler_dependencies_observed=False,compiler_calls=0,subject_library_loads=0,
        native_calls=0,original_C_calls=0,source_interpreter_calls_in_this_preparation=0,
        guest_calls=0,default_runtime_adopted=False,full_linux_acceptance="HOLD")
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path)
    args=parser.parse_args();report=source_report()
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        with args.report.open("xb") as out:
            out.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8"))
    print(json.dumps({k:report[k] for k in ("status","host_lock","checker",
        "frozen_source_input_count","planned_compiler_dependency_files",
        "exact_original_function_regions","compiler_calls","native_calls","original_C_calls")},
        sort_keys=True))
if __name__=="__main__":main()
