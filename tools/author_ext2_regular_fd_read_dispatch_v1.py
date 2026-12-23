#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Route ordinary typed read/pread through the existing descriptor surface."""
from __future__ import annotations
import argparse,copy,json,re,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_ext2_regular_read_owner_v1 as provider
from author_ext2_dir_fd_owner import HIA
parent=provider.parent
identity,require,functions=provider.identity,provider.require,provider.functions
SOURCE_REL="src/ext2_regular_fd_read_dispatch_v1.hepta"
ABI_REL="compatibility/native-ext2-regular-fd-read-dispatch-v1-abi.json"
AUTHOR_REL="tools/author_ext2_regular_fd_read_dispatch_v1.py"
REFERENCE_REL="tests/ext2_regular_fd_read_dispatch_v1_reference.py"
CASES_REL="tests/ext2_regular_fd_read_dispatch_v1_cases.py"
TEST_REL="tests/test_author_ext2_regular_fd_read_dispatch_v1.py"
DOC_REL="docs/native-ext2-regular-fd-read-dispatch-v1.md"
PARENT_SOURCE=provider.OWNER
PARENT_ABI="compatibility/native-ext2-regular-fd-seek-owner-v1-abi.json"
DISPATCH="native_ext2_dir_fd_dispatch"
OLD_SELECTOR="dfo_fd_number_known_regular_stack_v1"
SELECTOR="dfo_fd_route_regular_read_v1"
READ_IMPORT="native_ext2_regular_read_owner_v1"
IMPORT_LINE="import "+READ_IMPORT+"(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
EXPORTS=tuple(parent.EXPORTS)
PINS=dict(provider.PINS)

PINS.update({
 "src/ext2_regular_read_owner_v1.hepta": {
  "bytes": 75550,
  "sha256": "9905764937b4d5d82dd823ee60f6314b06d43b11b7885a527c838b4bf55ca2f0",
  "git_blob": "b8779ddb1189fd07e3f498858b12672fab6a80e7"
 },
 "compatibility/native-ext2-regular-read-owner-v1-abi.json": {
  "bytes": 11825,
  "sha256": "e1d4e1b18b74e2b5881f7a4357b1a27a68446cd4ea6503280ede9228d95118a6",
  "git_blob": "6e9336b4327a66a5872bd3dbb9ad31fa908da365"
 },
 "tools/author_ext2_regular_read_owner_v1.py": {
  "bytes": 15898,
  "sha256": "bebdd0d0721834deba84088ad5280fec177d6ba5643cfc80671708290c2fc3b0",
  "git_blob": "6996f362e8efde96f5c9602fee54191e8aa95a49"
 }
})

OLD_BLOCK="block fd_number(fd_number_image:readbuf,fd_number_context:mutbuf,fd_number_output:mutbuf,fd_number_number:u64)\n  v146:bool = call(fd_number_number) {\"function\":\"dfo_fd_number_known_regular_stack_v1\"}\n  branch v146 lookup(fd_number_image,fd_number_context,fd_number_output,fd_number_number) nosys()\n"
NEW_BLOCK="block fd_number(fd_number_image:readbuf,fd_number_context:mutbuf,fd_number_output:mutbuf,fd_number_number:u64)\n  read_route_value:u64 = call(fd_number_number) {\"function\":\"dfo_fd_route_regular_read_v1\"}\n  read_route_one:u64 = const() {\"value\":1}\n  read_route_match:bool = compare.eq(read_route_value,read_route_one)\n  branch read_route_match typed_read(fd_number_image,fd_number_context,fd_number_output) retained_fd_number(fd_number_image,fd_number_context,fd_number_output,fd_number_number,read_route_value)\nblock retained_fd_number(retained_fd_image:readbuf,retained_fd_context:mutbuf,retained_fd_output:mutbuf,retained_fd_number:u64,retained_fd_route:u64)\n  retained_fd_two:u64 = const() {\"value\":2}\n  retained_fd_known:bool = compare.eq(retained_fd_route,retained_fd_two)\n  branch retained_fd_known lookup(retained_fd_image,retained_fd_context,retained_fd_output,retained_fd_number) nosys()\nblock typed_read(typed_read_image:readbuf,typed_read_context:mutbuf,typed_read_output:mutbuf)\n  typed_read_result:u64 = call(typed_read_image,typed_read_context,typed_read_output) {\"function\":\"native_ext2_regular_read_owner_v1\"}\n  ret(typed_read_result)\n"

def read_inputs(root=ROOT):
 inputs={name:(Path(root)/name).read_bytes() for name in PINS}
 validate_inputs(inputs)
 return inputs
def validate_inputs(inputs):
 require(set(inputs)==set(PINS),"Routed read ancestor inventory differs")
 for name,wanted in PINS.items():require(identity(inputs[name])==wanted,"Routed read ancestor differs: "+name)
def selector_source():
 h=HIA();number,=h.function(SELECTOR,"number:u64","","u64")
 selected=h.calc("bool.or",[h.equal(number,0),h.equal(number,17)],"bool")
 h.branch(selected,"read",[],"retained",[number])
 h.block("read");h.ret(h.const(1))
 number,=h.block("retained","number:u64")
 accepted=None
 for value in (8,217,1,18,19,20,77,5,72):
  equal=h.equal(number,value)
  accepted=equal if accepted is None else h.calc("bool.or",[accepted,equal],"bool")
 h.branch(accepted,"known",[],"unknown",[])
 h.block("known");h.ret(h.const(2))
 h.block("unknown");h.ret(h.const(0));h.end()
 return "\n".join(h.lines)+"\n"
def restore_parent(candidate,inputs):
 validate_inputs(inputs);source=candidate.decode()
 old=functions(inputs[PARENT_SOURCE].decode());new=functions(source)
 require(len(old)==len(new)==128,"Routed owner function count differs")
 require(set(new)==set(old)-{OLD_SELECTOR}|{SELECTOR},"Routed owner function set differs")
 require(new[SELECTOR]==selector_source(),"Routing selector differs")
 for name in set(old)-{OLD_SELECTOR,DISPATCH}:
  require(new[name]==old[name],"Unrelated owner helper differs: "+name)
 require(new[DISPATCH].count(NEW_BLOCK)==1,"Routed dispatch block differs")
 dispatch=new[DISPATCH].replace(NEW_BLOCK,OLD_BLOCK,1)
 require(dispatch==old[DISPATCH],"Complete dispatch inverse differs")
 require(source.count(IMPORT_LINE)==1,"Additional import differs")
 restored=source.replace(IMPORT_LINE,"",1).replace(new[DISPATCH],dispatch,1).replace(new[SELECTOR],old[OLD_SELECTOR],1).encode()
 require(restored==inputs[PARENT_SOURCE],"Complete routed source inverse differs")
 return restored
def derive_source(inputs):
 validate_inputs(inputs)
 source=inputs[PARENT_SOURCE].decode();old=functions(source)
 require(len(old)==128 and OLD_SELECTOR in old and DISPATCH in old,"Parent surface differs")
 require(old[DISPATCH].count(OLD_BLOCK)==1,"Original selector block differs")
 require(source.count('{"function":"'+OLD_SELECTOR+'"}')==1,"Unexpected selector callers")
 require(IMPORT_LINE not in source,"Additional import already present")
 routed=old[DISPATCH].replace(OLD_BLOCK,NEW_BLOCK,1)
 source=source.replace(old[DISPATCH],routed,1).replace(old[OLD_SELECTOR],selector_source(),1)
 first=source.index("\nfn ")+1;source=source[:first]+IMPORT_LINE+source[first:]
 raw=source.encode();restore_parent(raw,inputs);parent.module_capacity(source)
 calls=set(re.findall(r'"function":"([^"]+)"',source))
 require(calls<=set(functions(source))|{READ_IMPORT,"native_ext2_dir_linear","native_ext2_dir_emit_batch"},"Unexpected routed call target")
 require(source.count('{"function":"'+READ_IMPORT+'"}')==1,"Read import callsite count differs")
 return raw

def abi_document(inputs):
 source=derive_source(inputs)
 old=json.loads(inputs[PARENT_ABI]);read=json.loads(inputs[provider.ABI_REL])
 abi=copy.deepcopy(old)
 abi["schema"]="heptakernel.native-ext2-regular-fd-read-dispatch-v1-abi.v1"
 abi["source"]={"path":SOURCE_REL,**identity(source)}
 abi["read_dispatch_v1_ancestor"]={"derived_from":old["derived_from"],"composition_delta":old["composition_delta"],"source":old["source"],"abi":{"path":PARENT_ABI,**PINS[PARENT_ABI]}}
 abi["derived_from"]={
  "source":PARENT_SOURCE,"source_identity":PINS[PARENT_SOURCE],
  "abi":PARENT_ABI,"abi_identity":PINS[PARENT_ABI],
  "source_commit":"1fd77c93a5f3ecce4b19bc696bec2f17e6b1c502",
  "read_provider":{"source":provider.SOURCE_REL,**PINS[provider.SOURCE_REL]},
  "read_provider_commit":"5e18e34401a9d7c10fb0eb205372b3b6a7161f8a",
  "original_function_count":128,"candidate_function_count":128,
  "preserved_complete_functions":126,
  "modified_original_functions":[DISPATCH,OLD_SELECTOR],
  "private_selector_replacement":{"previous":OLD_SELECTOR,"current":SELECTOR},
  "complete_dispatch_inverse_required":True,"complete_module_inverse_required":True,
  "exports_and_root_shapes_unchanged":True,"added_imports":[READ_IMPORT]}
 require(abi["exports"]==list(EXPORTS),"Parent export set differs")
 require(len(abi["imports"])==2,"Parent import set differs")
 abi["imports"].append({"contract":1,"effects":14,"name":READ_IMPORT,"parameters":[6,7,7],"register_words":6,"result":1,"source_call_sites":1})
 require("0,17,19" in abi["dispatch"],"Parent read dispatch group differs")
 del abi["dispatch"]["0,17,19"]
 abi["dispatch"]["0"]="Read through native_ext2_regular_read_owner_v1 using shared OFD position; ordinary output buffer."
 abi["dispatch"]["17"]="Pread64 through native_ext2_regular_read_owner_v1 using signed offset at request+48; complete context unchanged."
 abi["dispatch"]["19"]="Kind2 -> EISDIR; kinds1/3 -> EOPNOTSUPP."
 abi["order"]["dispatch"]=[
  "Original exact root shapes and complete common owner guard precede routing.",
  "3/32/33/292 use unchanged lifecycle and replacement helpers with their original error order.",
  "Full-width 0/17 delegate directly to the typed read provider before owner FD lookup; its negative pread offset check precedes descriptor lookup.",
  "Other known descriptor operations resolve fd low32 and retain all original ordering and behavior.",
  "Unknown full-width number returns ENOSYS before fd lookup."]
 abi["order"]["regular_read"]=copy.deepcopy(read["order"])
 abi["mutation"]["regular_read"]=copy.deepcopy(read["mutation"])

 abi["request"]["read_v1"]=copy.deepcopy(read["request"])
 abi["request"]["used_offsets"]["pread_signed_offset"]=48
 abi["request"]["full_u64"]+=["read/pread count","pread signed offset"]
 abi["excluded"]=[x.replace("Regular read/write/truncate in this bounded router","Regular write/truncate in this bounded router").replace("Kind3 data IO and file block mapping","Kind3 write IO and persistent block updates") for x in old["excluded"]]
 abi["ordinary_payload_capacity"]=parent.module_capacity(source.decode())
 abi["composition_delta"]={
  "replace_owner_only":True,"owner_exports":4,"owner_imports":3,
  "owner_metadata_records":7,"owner_relocation_count":3,
  "proposed_seven_object":{"objects":7,"records":18,"relocations":7,"exports":11,"metadata_bytes":5984},
  "compiled_or_linked":False,"old_stack_credit_inherited":False}
 abi["read_dispatch_v1"]={
  "provider":{"path":provider.SOURCE_REL,**PINS[provider.SOURCE_REL]},
  "abi":{"path":provider.ABI_REL,**PINS[provider.ABI_REL]},
  "selector":{"unknown":0,"read_or_pread":1,"other_known":2},
  "read_numbers_full_u64":[0,17],
  "other_known_numbers_full_u64":[8,217,1,18,19,20,77,5,72],
  "negative_pread_precedes_fd_and_kind":True,
  "opaque_user_address_not_dereferenced":True,
  "shared_offset_read_publication":"One original canonical cursor/generation transaction after all mapping preflight and output copy.",
  "source_only":True,"native_calls":0,"new_guests":0,
  "fresh_compilation_qualified":False,"fresh_stack_required":True}
 return abi
def abi_bytes(inputs):
 return (json.dumps(abi_document(inputs),indent=2,sort_keys=True)+"\n").encode()
def source_paths(root=ROOT):
 return sorted(set(provider.source_paths(root))|{Path(root)/name for name in PINS}|
  {Path(root)/name for name in (SOURCE_REL,ABI_REL,AUTHOR_REL,TEST_REL,REFERENCE_REL,CASES_REL,DOC_REL)})
def check(root=ROOT):
 inputs=read_inputs(root);source=derive_source(inputs)
 require((Path(root)/SOURCE_REL).read_bytes()==source,"Routed read HIA differs")
 require((Path(root)/ABI_REL).read_bytes()==abi_bytes(inputs),"Routed read ABI differs")
 return {"status":"SOURCE_PASS","source":identity(source),"functions":128,
  "unchanged_complete_parent_functions":126,"complete_source_inverse":True,
  "added_import":READ_IMPORT,"native_calls":0,"hia_compilers":0,"new_guests":0}
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--check",action="store_true");args=parser.parse_args()
 inputs=read_inputs()
 if not args.check:
  (ROOT/SOURCE_REL).write_bytes(derive_source(inputs));(ROOT/ABI_REL).write_bytes(abi_bytes(inputs))
 print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
