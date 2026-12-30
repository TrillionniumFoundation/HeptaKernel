#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check only source identities, exact regions and the prospective C include graph."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
LOCK=Path("compatibility/native-linux-in-aton-v1-host-reference-lock.json")
EXPECTED_LOCK_SHA256="1e43078576c47e611b472c811cdb0d363557af8b008cbf5cd50bbbb1c7cc4485"
EXPORTS=("reference_linux_in_aton_v1","reference_linux_in_aton_observations_v1")
SOURCE_COMMIT="16cbef94e89c1f9c881dfe96dee2b122e1c0610a"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
C_FLAGS=("-std=gnu11","-O2","-fPIC","-shared","-ffreestanding","-fno-builtin",
         "-fno-stack-protector","-fno-inline","-fvisibility=hidden","-fsigned-char","-nostdinc",
         "-nostdlib","-Wl,--no-undefined","-Wl,-z,noexecstack","-Wl,--build-id=none","-MD")
def require(ok,message):
    if not ok:raise ValueError(message)
def unique(pairs):
    out={}
    for name,value in pairs:
        require(name not in out,"Repeated JSON member")
        out[name]=value
    return out
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def safe_relative(name):
    require(type(name) is str,"Path is not a string")
    path=Path(name)
    require(not path.is_absolute() and ".." not in path.parts and path.as_posix()==name,
            "Unsafe or noncanonical repository path")
    return path
def check(root=ROOT):
    root=Path(root).resolve();inputs={}
    def read(name,pin=None):
        relative=safe_relative(name)
        path=root/relative
        require(not path.is_symlink() and path.resolve().is_relative_to(root),"Source symlink leaves the snapshot")
        raw=path.read_bytes();got=identity(raw)
        if pin:
            for key in ("bytes","sha256","git_blob"):
                require(key in pin and got[key]==pin[key],"Pinned source differs: "+name+"/"+key)
        inputs[name]={"local_path":name,**got}
        return raw
    lock_raw=read(LOCK.as_posix())
    require(identity(lock_raw)["sha256"]==EXPECTED_LOCK_SHA256,"Complete host-reference lock differs")
    lock=json.loads(lock_raw,object_pairs_hook=unique)
    require(lock["schema"]=="heptakernel.native-linux-in-aton-host-reference-lock.v1","Host-lock schema")
    require(lock["repository"]=="gregkh/linux" and lock["commit"]==LINUX_COMMIT,"Fixed Linux version")
    require(lock["source_module"]["repository"]=="TrillionniumFoundation/HeptaKernel" and
            lock["source_module"]["commit"]==SOURCE_COMMIT,"Published source module")
    require(lock["source_module"]["qualification_stage"]=="source_only","Source stage")
    require(len(lock["source_module"]["required_files"])==11,"Source-module functional closure")
    for item in lock["source_module"]["required_files"]:read(item["local_path"],item)
    source_lock=lock["source_lock"]
    raw_source_lock=read(source_lock["local_path"],source_lock)
    upstream_source_lock=json.loads(raw_source_lock,object_pairs_hook=unique)
    require(upstream_source_lock["commit"]==LINUX_COMMIT,"Original source-lock commit")
    require(lock["compiled_originals"]==[],"No whole original file may be claimed as compiled")
    require(lock["whole_original_translation_units_compiled"] is False and
            lock["whole_original_headers_compiled"] is False,"Whole-original scope")
    require(lock["configuration"]=={"CONFIG_ARCH_USE_BUILTIN_BSWAP":1,
            "__HAVE_BUILTIN_BSWAP32__":"Selected by the complete original compiler-gcc conditional"},
            "Builtin configuration")
    require(lock["required_compiler_flags"]==list(C_FLAGS),"Declared compiler flags")
    require("-fno-inline" in lock["required_compiler_flags"],"Original top-level entry must remain uninlined")
    require(lock["view_contract"]["counter_volatile"] is True and
            lock["view_contract"]["original_function_inlining_allowed"] is False,
            "Observable entry counter and original-call policy")
    require(lock["required_depfile_options"]==["-MF","<actual-depfile-path>"],"Depfile output contract")
    require(lock["required_public_exports"]==list(EXPORTS) and lock["required_undefined_symbols"]==[],
            "Required actual ELF gates")
    require(lock["actual_compiler_dependency_gate_passed"] is False and
            lock["actual_ELF_gate_passed"] is False and lock["C_compiler_calls"]==0 and
            lock["original_C_calls"]==0,"This source-only lock must not claim qualification")
    parents={}
    require(len(lock["files"])==10,"Ten complete original parents")
    for item in lock["files"]:
        require(item["repository"]=="gregkh/linux" and item["commit"]==LINUX_COMMIT,"Original parent source")
        require(item["upstream_path"] not in parents,"Repeated parent")
        parents[item["upstream_path"]]=read(item["local_path"],item)
    regions={}
    require(len(lock["compiled_regions"])==7,"Seven exact original regions")
    for item in lock["compiled_regions"]:
        name=item["local_path"];raw=read(name,item)
        require(name not in regions and item["upstream_path"] in parents,"Repeated region or missing parent")
        start,length=item["byte_offset"],item["bytes"]
        require(type(start) is int and type(length) is int and 0<=start and 0<length,"Region coordinates")
        require(parents[item["upstream_path"]][start:start+length]==raw,"Verbatim parent region differs")
        require(raw.endswith(b"\n"),"Region final LF")
        regions[name]=raw
    root_c="tests/linux_reference/in_aton_v1_regions/in-aton.c"
    root_decl="tests/linux_reference/in_aton_v1_regions/in-aton-declaration.h"
    for region_path,key in ((root_c,"exact_function_region"),(root_decl,"exact_public_declaration")):
        pinned=upstream_source_lock[key]
        require(identity(regions[region_path])=={k:pinned[k] for k in ("bytes","sha256","git_blob")},
                "Original function/declaration differs from the published source lock")
    config=regions["tests/linux_reference/in_aton_v1_regions/compiler-bswap-config.h"]
    swab=regions["tests/linux_reference/in_aton_v1_regions/swab32.h"]
    require(config==b"#if defined(CONFIG_ARCH_USE_BUILTIN_BSWAP)\n#define __HAVE_BUILTIN_BSWAP32__\n#define __HAVE_BUILTIN_BSWAP64__\n#define __HAVE_BUILTIN_BSWAP16__\n#endif /* CONFIG_ARCH_USE_BUILTIN_BSWAP */\n",
            "Complete original configuration block")
    require(swab.startswith(b"#ifdef __HAVE_BUILTIN_BSWAP32__\n#define __swab32(x) (__u32)__builtin_bswap32((__u32)(x))\n#else\n")
            and swab.endswith(b"\t__fswab32(x))\n#endif\n") and swab.count(b"#else\n")==1 and swab.count(b"#endif\n")==1,
            "Complete original builtin/fallback conditional")
    source_paths={row["upstream_path"] for row in lock["compiled_regions"]}
    inspected={item["upstream_path"] for item in lock["inspected_only_originals"]}
    require(inspected==set(parents)-source_paths and len(inspected)==4,"Inspected-only original headers")
    require(len(lock["host_shims"])==1,"One environment-only shim")
    shims={}
    for item in lock["host_shims"]:shims[item["local_path"]]=read(item["local_path"],item)
    wrapper_item=lock["host_wrapper"];wrapper_name=wrapper_item["local_path"]
    wrapper=read(wrapper_name,wrapper_item)
    require(wrapper_item["exports"]==list(EXPORTS),"Wrapper export binding")
    require(wrapper.count(b"#define CONFIG_ARCH_USE_BUILTIN_BSWAP 1\n")==1,"Configuration must be explicitly one")
    require(wrapper.count(b"return (__u64)in_aton((const char *)source);\n")==1,"Direct original return")
    require(wrapper.count(b"static volatile __u32 in_aton_v1_original_entries;\n")==1 and
            b"static __u32 in_aton_v1_original_entries;" not in wrapper,
            "The per-call original-entry counter must be volatile")
    require(wrapper.count(b"in_aton_v1_original_entries = 0;\n")==1 and
            wrapper.count(b"in_aton_v1_original_entries = 1;\n")==1,"Per-call entry observation")
    require(b"if (source_length > HIA_MAX_VIEW)\n" in wrapper and
            b"if (!in_aton_v1_required_bytes_resident(source, source_length))\n" in wrapper,
            "Bounded original-entry admission")
    require(len(shims)==1 and b'#define __force\n' in next(iter(shims.values())),"Sparse annotation environment")
    # This is a source graph, not an executed preprocessor or real depfile.
    compile_inputs={wrapper_name:wrapper,**regions,**shims}
    required=lock["required_actual_C_dependency_files"]
    require(type(required) is list and len(required)==len(set(required))==9 and
            sorted(required)==sorted(compile_inputs),"Required nine-member dependency set")
    reached=set();pending=[wrapper_name];edges=[]
    while pending:
        name=pending.pop()
        if name in reached:continue
        require(name in compile_inputs,"Undeclared source dependency")
        reached.add(name)
        raw=compile_inputs[name]
        includes=list(re.finditer(rb"^[ \t]*#[ \t]*include[ \t]+([^\r\n]+)",raw,re.M))
        for match in includes:
            token=match.group(1).decode("ascii")
            quoted=re.fullmatch(r'"([^"]+)"',token)
            require(quoted is not None,"Only exact quote includes are allowed in this hosted translation unit")
            child=(Path(name).parent/safe_relative(quoted.group(1))).as_posix()
            require(child in compile_inputs,"Include outside the complete prospective dependency set")
            edges.append({"from":name,"include":quoted.group(1),"to":child})
            pending.append(child)
    require(reached==set(required),"Prospective complete include closure differs")
    require(len(edges)==8 and all(edge["from"]==wrapper_name for edge in edges),"Expected direct include graph")
    for path in regions:
        require(wrapper.count(('#include "'+str(Path(path).relative_to(Path(wrapper_name).parent))+'"\n').encode())==1,
                "Each exact original region must be included once")
    self_relative="tools/check_linux_in_aton_v1_host_reference.py"
    if root==ROOT:
        read(self_relative)
    # Re-read exact source bytes; no files are modified by check().
    for name,item in inputs.items():
        require(identity((root/name).read_bytes())=={k:item[k] for k in ("bytes","sha256","git_blob")},
                "Source input changed during check")
    return {
        "schema":"heptakernel.in-aton-host-reference-source-check.v1",
        "status":"PASS_SOURCE_ONLY","source_commit":SOURCE_COMMIT,"linux_commit":LINUX_COMMIT,
        "whole_originals_compiled":0,"exact_regions":7,"complete_original_parents":10,
        "inspected_only_originals":4,"environment_shims":1,"prospective_C_dependency_count":9,
        "prospective_C_dependency_files":sorted(required),"quote_include_edges":edges,
        "required_public_exports":list(EXPORTS),"required_undefined_symbols":[],
        "required_compiler_flags":list(C_FLAGS),
        "actual_C_depfile_observed":False,"actual_C_ELF_observed":False,
        "configuration":{"CONFIG_ARCH_USE_BUILTIN_BSWAP":1},
        "observation":{"counter":"volatile original-entry marker at admitted call site; reset on every wrapper call",
                       "volatile_counter":True,"original_function_inlining_allowed":False,
                       "low_32":"0 or 1","upper_32":"fixed zero","WARN_counter_present":False},
        "compiler_calls":0,"C_compiler_calls":0,"original_C_calls":0,"native_calls":0,
        "source_interpreter_calls":0,"subject_library_loads":0,"guest_calls":0,
        "default_runtime_adopted":False,"full_linux_acceptance":"HOLD",
        "inputs":inputs
    }
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    report=check()
    raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open("xb") as stream:stream.write(raw)
    require(args.report.read_bytes()==raw,"Source-check report readback differs")
    print(json.dumps({"status":report["status"],"report":{"path":str(args.report.resolve()),**identity(raw)},
                      "compiled_regions":7,"prospective_C_dependencies":9,"C_compiler_calls":0,
                      "original_C_calls":0,"native_calls":0,"source_interpreter_calls":0},sort_keys=True))
if __name__=="__main__":main()
