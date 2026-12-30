#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure source/byte/include binding for the bounded original Linux glob fixture.

No author, model, HIA interpreter, compiler, C target or dynamic library runs.
The include closure here is prospective; a future compiler must supply its
actual -MD dependency list and pass the existing ELF/export/text gates.
"""
from __future__ import annotations
import argparse,hashlib,json,posixpath,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
 raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
LOCK=Path("compatibility/native-linux-glob-v1-host-reference-lock.json")
LOCK_SHA256="b0ab4b55c7e769bf45757547d427e677ad62fdfd98503c28bd5f01cadeee401c"
WRAPPER_SHA256="32a2ba62fc266488d4d48d1b373b3daab59dc5c6f87cc5bbe9e566c45b1bf59b"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
FLAGS=["-std=gnu11","-O2","-fPIC","-shared","-ffreestanding","-fno-builtin",
 "-fno-stack-protector","-fno-inline","-fvisibility=hidden","-fsigned-char",
 "-nostdinc","-nostdlib","-Wl,--no-undefined","-Wl,-z,noexecstack",
 "-Wl,--build-id=none","-MD"]
EXPORTS=["reference_linux_glob_match_v1","reference_linux_glob_observations_v1"]
def require(condition,message):
 if not condition:raise ValueError(message)
def unique(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate JSON key: "+key);result[key]=value
 return result
def strict(raw):
 return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda value:(_ for _ in ()).throw(ValueError("Nonfinite JSON")))
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
         "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def local_path(root,name):
 require(type(name) is str and name and not name.startswith("/") and "\\" not in name,"Invalid repository-relative path")
 path=Path(name);require(path.as_posix()==name and ".." not in path.parts and "." not in path.parts,"Noncanonical repository path")
 actual=root/path
 require(actual.resolve().is_relative_to(root.resolve()),"Source path escapes repository")
 require(not any((root/Path(*path.parts[:i])).is_symlink() for i in range(1,len(path.parts)+1)),"Symlink source dependency")
 return actual
def read_pin(root,pin):
 require(type(pin["bytes"]) is int and pin["bytes"]>=0,"Invalid pinned byte count")
 require(re.fullmatch("[0-9a-f]{64}",pin["sha256"]) and re.fullmatch("[0-9a-f]{40}",pin["git_blob"]),"Invalid pinned digest")
 path=local_path(root,pin["local_path"]);raw=path.read_bytes()
 require(identity(raw)=={key:pin[key] for key in ("bytes","sha256","git_blob")},"Pinned source changed: "+pin["local_path"])
 return raw
def reference_files(root=ROOT):
 root=Path(root).resolve();lock_path=local_path(root,str(LOCK));lock_raw=lock_path.read_bytes()
 require(hashlib.sha256(lock_raw).hexdigest()==LOCK_SHA256,"Host reference lock changed")
 lock=strict(lock_raw)
 require(lock["schema"]=="heptakernel.native-linux-glob-host-reference-lock.v1","Wrong host lock schema")
 require(lock["repository"]=="gregkh/linux" and lock["commit"]==LINUX_COMMIT,"Wrong original Linux source")
 source_commit=lock["source_module"]["source_commit"];publication=lock["source_module"]["source_publication_status"]
 require((source_commit is None and publication=="PENDING_ROOT_COMMIT") or
         (type(source_commit) is str and re.fullmatch("[0-9a-f]{40}",source_commit) is not None and
          publication=="PUBLISHED_FIXED_COMMIT"),
         "Source publication provenance requires an explicit reviewed revision")
 require(len(lock["source_module"]["required_files"])==16,"Frozen glob source inventory differs")
 pins=lock["source_module"]["required_files"]+lock["files"]+lock["compiled_regions"]+lock["host_shims"]+[lock["host_wrapper"]]
 seen={};raws={}
 for pin in pins:
  name=pin["local_path"]
  if name in seen:
   require({key:pin[key] for key in ("bytes","sha256","git_blob")}==seen[name],"Conflicting duplicate source pin")
   continue
  raw=read_pin(root,pin);seen[name]=identity(raw);raws[name]=raw
 require(len(raws)==51,"Complete source and C input inventory differs")
 source_lock=lock["source_lock"];source_raw=read_pin(root,source_lock)
 require(source_raw==raws[source_lock["local_path"]],"Source lock pin disagrees")
 original=strict(source_raw)
 require(original["commit"]==LINUX_COMMIT and original["target_original"]=="glob_match" and
         original["glob_match_len_implemented"] is False,"Wrong original API")
 for pin in original["files"]+original["donors"]:
  require(identity(raws[pin["local_path"]])=={key:pin[key] for key in ("bytes","sha256","git_blob")},"Frozen original/donor differs")
 require(lock["required_compiler_flags"]==FLAGS,"Compiler flag profile changed")
 require(lock["required_public_exports"]==EXPORTS and lock["required_undefined_symbols"]==[],"Dynamic export/import contract changed")
 require(lock["required_depfile_options"]==["-MD","-MF"],"Actual compiler dependency gate weakened")
 require(lock["compile_include_directories"]==["include","glob_v1_locked/include"],"Staged include search changed")
 require(lock["compiled_originals"]==["lib/glob.c"] and lock["translation_unit_count"]==1,"Whole original TU scope differs")
 require(lock["compilation_scope_status"]=="PROSPECTIVE_NOT_EXECUTED","Source preparation must not claim a C compilation")
 require(lock["original_C_text_modified"] is False and lock["glob_match_len_called"] is False,"Original C scope changed")
 require(lock["host_environment"]=={"CHAR_BIT":8,"unsigned_short_bits":16,"unsigned_int_bits":32,
  "unsigned_long_bits":64,"pointer_bits":64,"size_t_bits":64,"u64_bits":64,"bool_bytes":1,
  "plain_char":"signed","MODULE":1,"CONFIG_64BIT":1,"__DISABLE_EXPORTS":1},"Host type/configuration contract changed")
 for row in lock["compiled_regions"]:
  parent=raws[row["parent_path"]];start=row["byte_offset"]
  require(type(start) is int and 0<=start<=len(parent),"Invalid original region offset")
  require(parent[start:start+row["bytes"]]==raws[row["local_path"]],"Original macro/type region differs")
  require(row["bytes"]>0 and row["upstream_path"] in {pin["upstream_path"] for pin in lock["files"]},"Unbound original region")
 wrapper=raws[lock["host_wrapper"]["local_path"]]
 require(hashlib.sha256(wrapper).hexdigest()==WRAPPER_SHA256,"Complete wrapper template changed")
 require(wrapper.count(b'#include "glob_v1_locked/lib/glob.c"')==1,"Original C must be included exactly once")
 require(b"static volatile __u32 glob_original_entries;" in wrapper,"Volatile entry observation missing")
 require(wrapper.count(b"glob_original_entries++") == 1,"Entry observation count site differs")
 require(wrapper.count(b"actual = glob_match((const char *)pattern, (const char *)string);")==1,"Actual original call replaced")
 require(b"return (__u64)actual;" in wrapper and b"return (__u64)glob_original_entries;" in wrapper,"Actual original result or getter replaced")
 require(b"((const volatile unsigned char *)root)[(size_t)index]" in wrapper,"Ordered admission byte reads changed")
 require(wrapper.index(b"glob_original_entries = 0;") < wrapper.index(b"if (pattern_length > GLOB_MAX_VIEW") <
         wrapper.index(b"if (!glob_original_trajectory_is_resident(") < wrapper.index(b"glob_original_entries++;") <
         wrapper.index(b"actual = glob_match("),"Public entry order changed")
 require(not re.search(rb"#\s*define\s+(glob_match|glob_match_len|glob_match_str)\b",wrapper),"Original function substituted")
 require(b"strlen(" not in wrapper and b"memcpy(" not in wrapper and b"memset(" not in wrapper,
         "Wrapper must not NUL-prescan or copy/restore caller roots")
 shape=lock["view_contract"]
 require(shape["maximum_view_length"]==(1<<63)-1 and shape["bounded_refusal"]==(1<<64)-256 and
         shape["physical_words"]==4 and shape["unconditional_NUL_prescan"] is False and
         shape["actual_original_roots"]=="unchanged caller pointers" and
         shape["synthetic_terminators"] is False,"Bounded original-view contract changed")
 layout=lock["compile_input_layout"]
 require(type(layout) is dict and len(layout)==29 and layout["oracle.c"]==lock["host_wrapper"]["local_path"],
         "Prospective C compile layout changed")
 require(sorted(layout)==lock["required_actual_C_dependency_files"],"Required actual-MD inventory differs")
 require(len(set(layout.values()))==29 and all(name in raws for name in layout.values()),"Compile path alias or unbound input")
 stage={name:raws[value] for name,value in layout.items()}
 reached=set();pending=["oracle.c"];edges=[]
 while pending:
  here=pending.pop()
  if here in reached:continue
  reached.add(here)
  for match in re.finditer(rb'^\s*#\s*include\s*([<"])([^>"]+)[>"]',stage[here],re.M):
   delimiter,target=match.group(1),match.group(2).decode("ascii")
   require(not target.startswith("/") and "\\" not in target,"Invalid include path")
   bases=([posixpath.dirname(here)] if delimiter==b'"' else [])+lock["compile_include_directories"]
   candidates=[posixpath.normpath(posixpath.join(base,target)) for base in bases]
   selected=next((name for name in candidates if name in stage),None)
   require(selected is not None,"Unresolved staged include: "+here+" -> "+target)
   require(not selected.startswith("../"),"Include leaves staged root")
   edges.append({"from":here,"spelling":target,"selected":selected,"delimiter":delimiter.decode()})
   pending.append(selected)
 require(reached==set(stage),"Unreachable or unused prospective C dependency")
 require(lock["prospective_include_edges"]==edges,"Complete prospective include-edge order changed")
 require(all(lock[key]==0 for key in ("C_compiler_calls","original_C_calls","native_calls","author_calls","source_interpreter_calls","subject_library_loads")),
         "Source-only stage execution counts changed")
 require(lock["actual_compiler_dependency_gate_passed"] is False and lock["actual_ELF_gate_passed"] is False,
         "Future compiler/ELF gates incorrectly claimed")
 answer={name:{"path":str(root/name),**identity(raw)} for name,raw in sorted(raws.items())}
 answer[str(LOCK)]={"path":str(lock_path),**identity(lock_raw)}
 return answer,lock
def check(root=ROOT):
 root=Path(root).resolve();inputs,lock=reference_files(root)
 inputs[str(Path(__file__).resolve().relative_to(root))]={"path":str(Path(__file__).resolve()),**identity(Path(__file__).read_bytes())}
 return {"schema":"heptakernel.glob-C-source-preflight.v1","status":"PASS_STATIC_REFERENCE_BINDING",
  "inputs":inputs,"input_count":len(inputs),"frozen_source_files":16,"complete_original_files":18,
  "whole_original_C_translation_units_planned":["lib/glob.c"],
  "whole_original_headers_planned":lock["compiled_original_headers"],
  "exact_original_type_macro_regions":len(lock["compiled_regions"]),
  "prospective_C_dependency_files":lock["required_actual_C_dependency_files"],
  "prospective_C_dependency_count":len(lock["required_actual_C_dependency_files"]),
  "prospective_include_edges":lock["prospective_include_edges"],
  "prospective_include_edge_count":len(lock["prospective_include_edges"]),
  "required_public_exports":EXPORTS,"required_undefined_symbols":[],
  "actual_C_dependency_gate_passed":False,"actual_ELF_gate_passed":False,
  "source_publication_status":lock["source_module"]["source_publication_status"],
  "source_commit":lock["source_module"]["source_commit"],
  "original_C_calls":0,"C_compiler_calls":0,"author_calls":0,"model_calls":0,
  "source_interpreter_calls":0,"native_calls":0,"subject_library_loads":0,
  "original_kernel_tests_executed":False,"default_runtime_adopted":False,"full_linux_acceptance":"HOLD"}
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--report",required=True,type=Path)
 args=parser.parse_args();report=check()
 args.report.parent.mkdir(parents=True,exist_ok=True)
 with args.report.open("xb") as stream:stream.write((json.dumps(report,sort_keys=True,indent=2)+"\n").encode())
 print(json.dumps({"status":report["status"],"input_count":report["input_count"],
  "prospective_C_dependency_count":report["prospective_C_dependency_count"],
  "prospective_include_edge_count":report["prospective_include_edge_count"],
  "C_compiler_calls":0,"original_C_calls":0,"native_calls":0},sort_keys=True))
if __name__=="__main__":main()
