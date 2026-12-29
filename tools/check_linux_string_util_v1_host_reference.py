#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check exact original-C string utility inputs without compiling or executing targets."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/"compatibility/native-linux-string-util-v1-host-reference-lock.json"
SOURCE_LOCK=ROOT/"compatibility/native-linux-string-util-v1-linux-source-lock.json"
LOCK_SHA256="9b5b2e1d93771fdf987135fe2cff0e2e39301203d8c49dc0eede5e87b904b080"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
EXPORTS=("reference_linux_skip_spaces_v1","reference_linux_strim_v1",
         "reference_linux_sysfs_streq_v1","reference_linux_strreplace_v1",
         "reference_linux_string_util_observations_v1")
FLAGS=["-std=gnu11","-O2","-fno-strict-overflow","-fwrapv","-funsigned-char",
 "-fno-builtin","-fno-strict-aliasing","-fno-tree-loop-distribute-patterns",
 "-fno-stack-protector","-fvisibility=hidden","-ffunction-sections","-fdata-sections",
 "-Werror=implicit-function-declaration","-nostdinc","-nostdlib","-shared","-fPIC",
 "-Wl,--gc-sections","-Wl,--no-undefined","-Wl,-Bsymbolic","-Wl,--build-id=none",
 "-Wl,-z,noexecstack"]
ENVIRONMENT={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
SUFFIX=["-MD","-MF","{output}/oracle.d","-MT","heptakernel-string-util-reference",
 "-I{output}/include","-o","{output}/linux-string-util.so","{output}/oracle.c"]
REGIONS=(("strlen","lib/string.c",8748,117),
 ("skip_spaces","lib/string_helpers.c",19743,92),
 ("strim","lib/string_helpers.c",20140,206),
 ("sysfs_streq","lib/string_helpers.c",20773,251),
 ("strreplace","lib/string_helpers.c",23370,129))
def require(condition,message):
    if not condition:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def strict(raw):
    def pairs(items):
        result={}
        for k,v in items:
            require(k not in result,"Duplicate JSON key")
            result[k]=v
        return result
    def invalid(value):raise ValueError("Nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def identity(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def relative(name):
    require(type(name) is str and name and not Path(name).is_absolute()
            and all(p not in ("",".","..") for p in name.split("/")),"Noncanonical relative path")
    return ROOT/name
def check(row):
    require(set(row)=={"local_path","bytes","sha256","git_blob"},"Wrong file identity fields")
    raw=relative(row["local_path"]).read_bytes()
    require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"],
            "Complete file identity changed: "+row["local_path"])
    return raw
def reference_files():
    raw=LOCK.read_bytes()
    require(sha(raw)==LOCK_SHA256,"Complete fixed host lock changed")
    host=strict(raw)
    lock=strict(check(host["source_lock"]))
    require(lock==strict(SOURCE_LOCK.read_bytes()),"Wrong original source lock")
    for item in (host,lock):
        require(item["repository"]=="gregkh/linux" and item["commit"]==LINUX_COMMIT,
                "Wrong original revision")
    require(host["compiled_originals"]==["lib/ctype.c"] and
            host["compiled_original_headers"]==["include/linux/ctype.h"],"Wrong complete original compile set")
    names=["include/linux/ctype.h","include/linux/string.h","lib/ctype.c","lib/string.c","lib/string_helpers.c"]
    originals={}
    require(sorted(r["upstream_path"] for r in lock["files"])==names,"Wrong original parent inventory")
    for row in lock["files"]:
        path=row["upstream_path"]
        require(row["local_path"]=="tests/linux_reference/string_util_v1_locked/"+path,
                "Wrong complete original path")
        originals[path]=check({k:row[k] for k in ("local_path","bytes","sha256","git_blob")})
    require(host["complete_original_file_inventory"]==lock["files"],"Original inventories differ")
    require([r["function"] for r in host["compiled_regions"]]==[r[0] for r in REGIONS],
            "Wrong exact region order")
    compiled={}
    for row,(name,path,offset,size) in zip(host["compiled_regions"],REGIONS,strict=True):
        require(set(row)=={"function","source_upstream_path","source_local_path","source_bytes",
                "source_sha256","source_git_blob","byte_offset","bytes","sha256","compiled_file"},
                "Wrong region binding fields")
        parent=originals[path];region=parent[offset:offset+size]
        require(row["source_upstream_path"]==path and
                row["source_local_path"]=="tests/linux_reference/string_util_v1_locked/"+path and
                row["source_bytes"]==len(parent) and row["source_sha256"]==sha(parent) and
                row["source_git_blob"]==git_blob(parent),"Changed complete region parent")
        require(row["byte_offset"]==offset and row["bytes"]==size and row["sha256"]==sha(region),
                "Changed region slice")
        require(row["compiled_file"]["local_path"]==
                "tests/linux_reference/string_util_v1_shim/original_regions/"+name+".inc",
                "Wrong compiled region path")
        require(check(row["compiled_file"])==region,"Changed original function bytes")
        compiled[name]=region
    prototype=host["prototype_evidence"]
    require(prototype["upstream_path"]=="include/linux/string.h" and
            prototype["source"]==next({k:r[k] for k in ("local_path","bytes","sha256","git_blob")}
              for r in lock["files"] if r["upstream_path"]=="include/linux/string.h"),
            "Changed prototype parent")
    original_header=check(prototype["source"])
    for row in prototype["declarations"]:
        encoded=row["text"].encode("ascii")
        require(original_header[row["byte_offset"]:row["byte_offset"]+row["bytes"]]==encoded and
                len(encoded)==row["bytes"] and sha(encoded)==row["sha256"],
                "Original declaration changed")
    require(len(prototype["declarations"])==5,"Five prototype declarations required")
    require(sorted(host["host_shims"])==["compiler","ctype","export","string","types"],
            "Wrong host header set")
    files={"oracle.c":check(host["wrapper"])}
    for name,row in host["host_shims"].items():
        require(row["local_path"]=="tests/linux_reference/string_util_v1_shim/linux/"+name+".h",
                "Wrong host header path")
        files["include/linux/"+name+".h"]=check(row)
    files["string_util_v1_locked/lib/ctype.c"]=originals["lib/ctype.c"]
    files["string_util_v1_locked/include/linux/ctype.h"]=originals["include/linux/ctype.h"]
    for name,region in compiled.items():files["include/original_regions/"+name+".inc"]=region
    require(len(files)==13 and sorted(files)==sorted(host["compile_input_layout"]),"Wrong thirteen-input layout")
    for name,row in host["compile_input_layout"].items():
        require(check(row)==files[name],"Changed staged compile input")
    check(host["documentation"])
    require(host["compile_environment"]==ENVIRONMENT and host["required_compile_flags"]==FLAGS and
            host["compile_recipe_suffix"]==SUFFIX,"Changed compile recipe")
    require(host["expected_exports"]==list(EXPORTS) and host["expected_undefined_imports"]==[],
            "Wrong dynamic symbol contract")
    require(host["strim_same_array_prefix"]==dict(actual_C_array_bytes=4097,prefix_bytes=1,
        original_argument="bounded + 1",input_copy="Through the original first NUL inclusive.",
        caller_store_empty=0,caller_store_nonempty=1,complete_copy_back=False,
        original_strim_mutates_actual_caller_root=False,
        adapter_publishes_original_terminator_position=True),"Changed strim pointer and publication contract")
    require(host["wrapper_observations"]==dict(low32="Original target entries after admission.",
        high32=0,volatile_u32=True,reset_per_wrapper=True,increment_immediately_before_target=True,
        serial_wrapper_getter_required=True,warning_counter=False,thread_safety_claimed=False),
        "Changed serial counter contract")
    require(host["qualification_stage"]=="SOURCE_ONLY" and host["compiler_calls"]==0 and
            host["native_calls"]==0 and host["original_C_calls"]==0 and
            host["default_runtime_adopted"] is False and host["full_linux_acceptance"]=="HOLD",
            "Source fixture must not claim native qualification")
    return files,host
def source_report():
    files,host=reference_files()
    return dict(schema="heptakernel.string-util-host-source-check.v1",status="PASS_SOURCE_ONLY",
        host_lock=identity(LOCK),source_lock=identity(SOURCE_LOCK),checker=identity(Path(__file__)),
        actual_compiler_dependencies_observed=False,planned_compiler_dependency_files=len(files),
        planned_compile_inputs={name:dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
          for name,raw in sorted(files.items())},complete_originals=len(host["complete_original_file_inventory"]),
        exact_original_function_regions=len(host["compiled_regions"]),original_prototype_declarations=5,
        compiled_whole_original_units=host["compiled_originals"],
        expected_exports=host["expected_exports"],expected_undefined_imports=[],
        strim_same_array_prefix=host["strim_same_array_prefix"],
        compiler_calls=0,subject_library_loads=0,native_calls=0,original_C_calls=0,guest_calls=0,
        default_runtime_adopted=False,full_linux_acceptance="HOLD")
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path)
    args=parser.parse_args();report=source_report()
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        with args.report.open("xb") as out:
            out.write((json.dumps(report,indent=2,sort_keys=True)+"\n").encode("utf-8"))
    print(json.dumps({k:report[k] for k in ("status","host_lock","checker",
       "planned_compiler_dependency_files","complete_originals","exact_original_function_regions",
       "compiler_calls","native_calls","original_C_calls")},sort_keys=True))
if __name__=="__main__":main()
