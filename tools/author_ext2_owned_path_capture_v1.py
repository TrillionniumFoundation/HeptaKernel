#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary owned-span capture and a parent-aware ext2 composition.

This source author emits HIA text only. It keeps every complete original openat
function byte-for-byte and exports a readonly prefix plus four complete helpers. It does
not grant access to a user pointer, translate an address, or change an old file.
"""
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
ORIGINAL="src/ext2_typed_openat_string_v1.hepta"
PREFLIGHT_SOURCE="src/ext2_typed_openat_string_preflight_v1.hepta"
CAPTURE_SOURCE="src/ext2_owned_path_capture_v1.hepta"
CALLER_SOURCE="src/ext2_typed_openat_owned_span_v1.hepta"
ABI="compatibility/native-ext2-owned-path-capture-v1-abi.json"
PREFLIGHT="native_ext2_typed_openat_string_preflight_v1"
CAPTURE="native_ext2_owned_path_capture_v1"
CALLER="native_ext2_typed_openat_owned_span_v1"
OPENAT="native_ext2_typed_openat_string_v1"
HELPERS=("top_prepare_v1","dfo_op_state_at","top_dir_open_explicit_v1","top_regular_open_explicit_v1")
CONTEXT_BYTES=1336192
CAPTURE_BYTES=4096
WORKSPACE_BYTES=CONTEXT_BYTES+CAPTURE_BYTES
PINS={
 "src/ext2_typed_openat_string_v1.hepta":(116209,"0055489a6549ac1bd52ca337751a9eb966114953414794f43b6ab3234f51e913"),
 "compatibility/native-ext2-typed-openat-string-v1-abi.json":(22748,"1e7ef46719fad9a95b128da3ca65c8b3155ce6ef0b91c0f41da0d2771ebb7331"),
 "src/linux_string_span_v1.hepta":(8212,"91de82a993aa9018271f0340fbb6ff740985a5f2bf981aa293075ed47bfa4f8c"),
 "src/linux_string_copy_v1.hepta":(6956,"f7b2776f1f4b5672f1457ec3d4940cd1a61dec53b73680304ce2ebde67346b2e"),
}
sha=lambda raw:hashlib.sha256(raw).hexdigest()
CAPTURE_TEXT="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_ext2_owned_path_capture_v1)\nimport native_linux_strnchr_v1(readbuf,u64,u64) -> (u64) effects(read,trap)\nimport native_linux_stpcpy_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)\nfn native_ext2_owned_path_capture_v1(source:readbuf,capture:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(source:readbuf,capture:mutbuf)\n  capacity:usize = buffer.len(capture)\n  page:usize = const() {\"value\":4096}\n  shape:bool = compare.eq(capacity,page)\n  branch shape scan(source,capture) invalid()\nblock scan(scan_source:readbuf,scan_capture:mutbuf)\n  zero:u64 = const() {\"value\":0}\n  limit:u64 = const() {\"value\":4096}\n  result:u64 = call(scan_source,zero,limit) {\"function\":\"native_linux_strnchr_v1\"}\n  missing:u64 = const() {\"value\":18446744073709551615}\n  not_found:bool = compare.eq(result,missing)\n  branch not_found too_long() checked(scan_source,scan_capture,result)\nblock checked(checked_source:readbuf,checked_capture:mutbuf,checked_result:u64)\n  bad:u64 = const() {\"value\":18446744073709551360}\n  faulted:bool = compare.eq(checked_result,bad)\n  branch faulted fault() admitted(checked_source,checked_capture,checked_result)\nblock admitted(admitted_source:readbuf,admitted_capture:mutbuf,admitted_result:u64)\n  bound:u64 = const() {\"value\":4096}\n  within:bool = compare.lt(admitted_result,bound)\n  branch within copy(admitted_source,admitted_capture,admitted_result) corrupt()\nblock copy(copy_source:readbuf,copy_capture:mutbuf,copy_length:u64)\n  one:u64 = const() {\"value\":1}\n  count:u64 = int.add.wrap(copy_length,one)\n  first:usize = const() {\"value\":0}\n  bytes:usize = int.cast(count) {\"mode\":\"wrap\"}\n  prefix:readbuf = borrow.read_range(copy_source,first,bytes)\n  copied:u64 = call(prefix,copy_capture) {\"function\":\"native_linux_stpcpy_v1\"}\n  _ = loan.end(prefix)\n  equal:bool = compare.eq(copied,copy_length)\n  branch equal returned(copied) corrupt()\nblock returned(returned_value:u64)\n  ret(returned_value)\nblock invalid()\n  invalid_value:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_value)\nblock too_long()\n  long_value:u64 = const() {\"value\":18446744073709551580}\n  ret(long_value)\nblock fault()\n  fault_value:u64 = const() {\"value\":18446744073709551602}\n  ret(fault_value)\nblock corrupt()\n  corrupt_value:u64 = const() {\"value\":18446744073709551611}\n  ret(corrupt_value)\nend\n"
PRIOR_R3_CALLER_TEXT="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_ext2_typed_openat_owned_span_v1)\nimport native_ext2_typed_openat_string_preflight_v1(readbuf,mutbuf,readbuf) -> (u64) effects(read,trap)\nimport native_ext2_owned_path_capture_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)\nimport native_ext2_typed_openat_string_v1(readbuf,mutbuf,readbuf) -> (u64) effects(read,write,trap)\nfn native_ext2_typed_openat_owned_span_v1(image:readbuf,workspace:mutbuf,source:readbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(image:readbuf,workspace:mutbuf,source:readbuf)\n  status:u64 = call(image,workspace,source) {\"function\":\"owned_span_prepare\"}\n  zero:u64 = const() {\"value\":0}\n  ready:bool = compare.eq(status,zero)\n  branch ready open(image,workspace) returned(status)\nblock open(open_image:readbuf,open_workspace:mutbuf)\n  begin:usize = const() {\"value\":0}\n  context_bytes:usize = const() {\"value\":1336192}\n  path_bytes:usize = const() {\"value\":4096}\n  context:mutbuf = borrow.mut_range(open_workspace,begin,context_bytes)\n  path:readbuf = borrow.read_range(open_workspace,context_bytes,path_bytes)\n  opened:u64 = call(open_image,context,path) {\"function\":\"native_ext2_typed_openat_string_v1\"}\n  _ = loan.end(path)\n  _ = loan.end(context)\n  ret(opened)\nblock returned(returned_status:u64)\n  ret(returned_status)\nend\nfn owned_span_prepare(image:readbuf,workspace:mutbuf,source:readbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(image:readbuf,workspace:mutbuf,source:readbuf)\n  workspace_bytes:usize = buffer.len(workspace)\n  required:usize = const() {\"value\":1340288}\n  shape:bool = compare.eq(workspace_bytes,required)\n  branch shape preflight(image,workspace,source) invalid()\nblock preflight(preflight_image:readbuf,preflight_workspace:mutbuf,preflight_source:readbuf)\n  first:usize = const() {\"value\":0}\n  context_bytes:usize = const() {\"value\":1336192}\n  path_bytes:usize = const() {\"value\":4096}\n  context:mutbuf = borrow.mut_range(preflight_workspace,first,context_bytes)\n  path:readbuf = borrow.read_range(preflight_workspace,context_bytes,path_bytes)\n  status:u64 = call(preflight_image,context,path) {\"function\":\"native_ext2_typed_openat_string_preflight_v1\"}\n  _ = loan.end(path)\n  _ = loan.end(context)\n  preflight_zero:u64 = const() {\"value\":0}\n  admitted:bool = compare.eq(status,preflight_zero)\n  branch admitted capture(preflight_workspace,preflight_source) returned(status)\nblock capture(capture_workspace:mutbuf,capture_source:readbuf)\n  offset:usize = const() {\"value\":1336192}\n  bytes:usize = const() {\"value\":4096}\n  destination:mutbuf = borrow.mut_range(capture_workspace,offset,bytes)\n  result:u64 = call(capture_source,destination) {\"function\":\"native_ext2_owned_path_capture_v1\"}\n  _ = loan.end(destination)\n  limit:u64 = const() {\"value\":4096}\n  captured:bool = compare.lt(result,limit)\n  zero:u64 = const() {\"value\":0}\n  branch captured returned(zero) returned(result)\nblock returned(returned_status:u64)\n  ret(returned_status)\nblock invalid()\n  invalid_value:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_value)\nend\n"
CALLER_TEXT="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_ext2_typed_openat_owned_span_v1)\nimport native_ext2_typed_openat_string_preflight_v1(readbuf,mutbuf,readbuf) -> (u64) effects(read,trap)\nimport native_ext2_owned_path_capture_v1(readbuf,mutbuf) -> (u64) effects(read,write,trap)\nimport top_prepare_v1(readbuf,mutbuf,readbuf) -> (u64) effects(read,trap)\nimport dfo_op_state_at(mutbuf,u64) -> (u64) effects(read,trap)\nimport top_dir_open_explicit_v1(readbuf,mutbuf,u64,u64) -> (u64) effects(read,write,trap)\nimport top_regular_open_explicit_v1(readbuf,mutbuf,u64,u64) -> (u64) effects(read,write,trap)\nfn native_ext2_typed_openat_owned_span_v1(image:readbuf,workspace:mutbuf,source:readbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(image:readbuf,workspace:mutbuf,source:readbuf)\n  status:u64 = call(image,workspace,source) {\"function\":\"owned_span_prepare\"}\n  zero:u64 = const() {\"value\":0}\n  ready:bool = compare.eq(status,zero)\n  branch ready resolve(image,workspace) returned(status)\nblock resolve(resolve_image:readbuf,resolve_workspace:mutbuf)\n  begin:usize = const() {\"value\":0}\n  context_bytes:usize = const() {\"value\":1336192}\n  path_bytes:usize = const() {\"value\":4096}\n  context:mutbuf = borrow.mut_range(resolve_workspace,begin,context_bytes)\n  path:readbuf = borrow.read_range(resolve_workspace,context_bytes,path_bytes)\n  plan:u64 = call(resolve_image,context,path) {\"function\":\"top_prepare_v1\"}\n  _ = loan.end(path)\n  _ = loan.end(context)\n  limit:u64 = const() {\"value\":9223372036854775808}\n  resolved:bool = compare.lt(plan,limit)\n  branch resolved publish(resolve_image,resolve_workspace,plan) returned(plan)\nblock publish(publish_image:readbuf,publish_workspace:mutbuf,publish_plan:u64)\n  published:u64 = call(publish_image,publish_workspace,publish_plan) {\"function\":\"owned_span_publish\"}\n  ret(published)\nblock returned(returned_status:u64)\n  ret(returned_status)\nend\nfn owned_span_prepare(image:readbuf,workspace:mutbuf,source:readbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(image:readbuf,workspace:mutbuf,source:readbuf)\n  workspace_bytes:usize = buffer.len(workspace)\n  required:usize = const() {\"value\":1340288}\n  shape:bool = compare.eq(workspace_bytes,required)\n  branch shape preflight(image,workspace,source) invalid()\nblock preflight(preflight_image:readbuf,preflight_workspace:mutbuf,preflight_source:readbuf)\n  first:usize = const() {\"value\":0}\n  context_bytes:usize = const() {\"value\":1336192}\n  path_bytes:usize = const() {\"value\":4096}\n  context:mutbuf = borrow.mut_range(preflight_workspace,first,context_bytes)\n  path:readbuf = borrow.read_range(preflight_workspace,context_bytes,path_bytes)\n  status:u64 = call(preflight_image,context,path) {\"function\":\"native_ext2_typed_openat_string_preflight_v1\"}\n  _ = loan.end(path)\n  _ = loan.end(context)\n  preflight_zero:u64 = const() {\"value\":0}\n  admitted:bool = compare.eq(status,preflight_zero)\n  branch admitted capture(preflight_workspace,preflight_source) returned(status)\nblock capture(capture_workspace:mutbuf,capture_source:readbuf)\n  offset:usize = const() {\"value\":1336192}\n  bytes:usize = const() {\"value\":4096}\n  destination:mutbuf = borrow.mut_range(capture_workspace,offset,bytes)\n  result:u64 = call(capture_source,destination) {\"function\":\"native_ext2_owned_path_capture_v1\"}\n  _ = loan.end(destination)\n  limit:u64 = const() {\"value\":4096}\n  captured:bool = compare.lt(result,limit)\n  zero:u64 = const() {\"value\":0}\n  branch captured returned(zero) returned(result)\nblock returned(returned_status:u64)\n  ret(returned_status)\nblock invalid()\n  invalid_value:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_value)\nend\nfn owned_span_publish(image:readbuf,workspace:mutbuf,plan:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(image:readbuf,workspace:mutbuf,plan:u64)\n  mask:u64 = const() {\"value\":4294967295}\n  inode:u64 = bit.and(plan,mask)\n  shift:u64 = const() {\"value\":32}\n  kind:u64 = int.shr.checked(plan,shift)\n  two:u64 = const() {\"value\":2}\n  is_directory:bool = compare.eq(kind,two)\n  first:usize = const() {\"value\":0}\n  context_bytes:usize = const() {\"value\":1336192}\n  context:mutbuf = borrow.mut_range(workspace,first,context_bytes)\n  flags_at:u64 = const() {\"value\":40}\n  flags:u64 = call(context,flags_at) {\"function\":\"dfo_op_state_at\"}\n  _ = loan.end(context)\n  branch is_directory directory(image,workspace,inode,flags) regular(image,workspace,inode,flags)\nblock directory(directory_image:readbuf,directory_workspace:mutbuf,directory_inode:u64,directory_flags:u64)\n  directory_first:usize = const() {\"value\":0}\n  directory_bytes:usize = const() {\"value\":1336192}\n  directory_context:mutbuf = borrow.mut_range(directory_workspace,directory_first,directory_bytes)\n  directory_result:u64 = call(directory_image,directory_context,directory_inode,directory_flags) {\"function\":\"top_dir_open_explicit_v1\"}\n  _ = loan.end(directory_context)\n  ret(directory_result)\nblock regular(regular_image:readbuf,regular_workspace:mutbuf,regular_inode:u64,regular_flags:u64)\n  regular_first:usize = const() {\"value\":0}\n  regular_bytes:usize = const() {\"value\":1336192}\n  regular_context:mutbuf = borrow.mut_range(regular_workspace,regular_first,regular_bytes)\n  regular_result:u64 = call(regular_image,regular_context,regular_inode,regular_flags) {\"function\":\"top_regular_open_explicit_v1\"}\n  _ = loan.end(regular_context)\n  ret(regular_result)\nend\n"

def functions(raw):
 rows=list(re.finditer(rb"^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n",raw,re.M|re.S))
 result={m[1].decode():m[0] for m in rows}
 assert len(rows)==len(result) and rows
 return result

def reachable_blocks(raw):
 text=raw.decode("ascii")
 declaration=re.search(r"^fn [^\n]* entry\((\w+)\)$",text,re.M);assert declaration
 rows=list(re.finditer(r"^block (\w+)\([^\n]*\)\n(.*?)(?=^block |^end\n)",text,re.M|re.S))
 blocks={row[1]:row[2] for row in rows};assert len(rows)==len(blocks)>0
 edges={}
 for name,body in blocks.items():
  terminal=body.rstrip().splitlines()[-1].strip()
  if terminal.startswith("branch "):
   destinations=re.findall(r"(\w+)\(",terminal)
   assert len(destinations)==2
  elif terminal.startswith("jump "):
   destinations=re.findall(r"(\w+)\(",terminal)
   assert len(destinations)==1
  else:
   assert terminal.startswith("ret(")
   destinations=[]
  assert all(target in blocks for target in destinations)
  edges[name]=destinations
 reached=set();pending=[declaration[1]]
 while pending:
  name=pending.pop()
  if name not in reached:reached.add(name);pending.extend(edges[name])
 return dict(entry=declaration[1],blocks=list(blocks),edges=edges,reachable=sorted(reached))

def preflight_source(original):
 old=functions(original);assert len(old)==53
 prepare=old["top_prepare_v1"]
 before,tail=prepare.split(b"block capture(",1)
 negative_original=b"block returned("+tail.split(b"block returned(",1)[1]
 # The new prefix never reaches the old empty-path block: it ends before scan.
 # The unchanged compiler requires every declared block to be reachable.
 unused=b"block empty("+negative_original.split(b"block empty(",1)[1].split(b"end\n",1)[0]
 assert unused.endswith(b"  ret(empty_value)\n") and negative_original.count(unused)==1
 negative=negative_original.replace(unused,b"",1)
 prefix=before.replace(b"fn top_prepare_v1(",("fn "+PREFLIGHT+"(").encode(),1)
 # The unchanged capacity-success edge now ends before scanning any pathname.
 finish=(b"block capture(capture_image:readbuf,capture_context:mutbuf,capture_path:readbuf)\n"
         b"  preflight_success:u64 = const() {\"value\":0}\n"
         b"  ret(preflight_success)\n")
 extra=prefix+finish+negative
 header=("exports("+OPENAT+")\n").encode()
 replacement=("exports("+",".join((OPENAT,PREFLIGHT,*HELPERS))+")\n").encode()
 assert original.count(header)==1
 result=original.replace(header,replacement,1)+extra
 parsed=functions(result)
 assert len(parsed)==54 and all(parsed[name]==body for name,body in old.items())
 # Inverse removes only the new export and the newly appended readonly prefix.
 assert result[:-len(extra)].replace(replacement,header,1)==original
 assert b"buffer.store" not in extra and b"top_capture_v1" not in extra
 assert extra[:len(prefix)]==prefix and extra.endswith(negative)
 graph=reachable_blocks(extra)
 assert set(graph["reachable"])==set(graph["blocks"])
 return result,dict(original_complete_functions=53,retained_complete_functions={
  name:dict(bytes=len(body),sha256=sha(body)) for name,body in old.items()},
  original_prepare_sha256=sha(prepare),new_prefix_sha256=sha(extra),
  unchanged_prepare_prefix_bytes=len(before),retained_negative_tail_bytes=len(negative),
  original_negative_tail_bytes=len(negative_original),
  removed_unreachable_blocks={"empty":dict(bytes=len(unused),sha256=sha(unused))},
  complete_new_prefix_control_flow=graph,
  only_added_success_edge="capacity success returns full-u64 zero before capture",
  full_original_inverse_equal=True,no_path_payload_read=True,no_context_store=True)


def unique_ssa_definitions(raw):
 result={}
 for name,body in functions(raw).items():
  text=body.decode("ascii")
  names=[]
  for parameters in re.findall(r"^block \w+\(([^)]*)\)",text,re.M):
   names.extend(re.findall(r"(\w+):\w+",parameters))
  names.extend(re.findall(r"^  (\w+):\w+ =",text,re.M))
  assert len(names)==len(set(names)),(name,[n for n in names if names.count(n)>1])
  result[name]=dict(definitions=len(names),unique_names=True)
 return result

def caller_renaming_binding():
 before=PRIOR_R3_CALLER_TEXT
 for current,original in (
  ("workspace_bytes:usize = buffer.len(workspace)","bytes:usize = buffer.len(workspace)"),
  ("compare.eq(workspace_bytes,required)","compare.eq(bytes,required)"),
  ('preflight_zero:u64 = const() {"value":0}','zero:u64 = const() {"value":0}'),
  ("compare.eq(status,preflight_zero)","compare.eq(status,zero)")):
  assert before.count(current)==1
  before=before.replace(current,original,1)
 raw=before.encode()
 assert len(raw)==3061 and sha(raw)=="3335e8b3fcfb6658fb618f295583d01e523a0da308eec3118fbde4cff776a11b"
 return dict(original_rejected_source=dict(bytes=len(raw),sha256=sha(raw)),
  scope="owned_span_prepare",renamed_definitions=[
   dict(block="start",old="bytes",new="workspace_bytes",type="usize"),
   dict(block="preflight",old="zero",new="preflight_zero",type="u64")],
  corresponding_uses_renamed=2,instructions_and_order_unchanged=True,
  control_flow_unchanged=True,loan_operations_unchanged=True,abi_unchanged=True,
  complete_inverse_byte_identity=True)


def helper_composition_binding(original):
 rows=functions(original)
 params={
  "top_prepare_v1":([6,7,6],10,6),
  "dfo_op_state_at":([7,1],10,3),
  "top_dir_open_explicit_v1":([6,7,1,1],14,6),
  "top_regular_open_explicit_v1":([6,7,1,1],14,6)}
 assert tuple(params)==HELPERS
 assert CALLER_TEXT.count('"function":"'+OPENAT+'"')==0
 for name in HELPERS:assert CALLER_TEXT.count('"function":"'+name+'"')==1
 return dict(original_public_body=dict(bytes=len(rows[OPENAT]),sha256=sha(rows[OPENAT])),
  original_body_retained=True,
  helper_exports={name:dict(bytes=len(rows[name]),sha256=sha(rows[name]),
   parameters=params[name][0],effects=params[name][1],register_words=params[name][2],
   entire_function_unchanged=True) for name in HELPERS},
  stages=[
   dict(original="top_prepare_v1",new="resolve block calls full exported top_prepare_v1 after real capture",
    result="actual complete u64 plan or refusal; negative plan immediately returned"),
   dict(original="target block",new="owned_span_publish",
    inode="actual plan & 0xffffffff",kind="actual plan >> 32",directory="actual kind == 2",
    flags="full dfo_op_state_at(context,40) return"),
   dict(original="directory block",new="full top_dir_open_explicit_v1 export",
    arguments=["same image","same exact original context","actual plan low32","actual full flags"]),
   dict(original="regular block",new="full top_regular_open_explicit_v1 export",
    arguments=["same image","same exact original context","actual plan low32","actual full flags"])],
  single_native_entry=True,host_sequence=False,private_offset_calls=False,
  all_helpers_use_normal_declared_imports_and_relocations=True,
  original_public_prologue_is_not_nested_in_new_entry=True)

def compose():
 for rel,wanted in PINS.items():
  raw=(ROOT/rel).read_bytes();assert (len(raw),sha(raw))==wanted,rel
 original=(ROOT/ORIGINAL).read_bytes()
 preflight,lineage=preflight_source(original)
 outputs={PREFLIGHT_SOURCE:preflight,CAPTURE_SOURCE:CAPTURE_TEXT.encode(),CALLER_SOURCE:CALLER_TEXT.encode()}
 for raw in outputs.values():
  assert raw.startswith(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n")
  assert b"x86." not in raw and b"privilege" not in raw
  unique_ssa_definitions(raw)
 contract=dict(schema="heptakernel.native-ext2-owned-path-capture-v1-abi.v1",
  profile="hepta.hia.program.disjoint.v1",contract=1,
  exports={
   PREFLIGHT:dict(parameters=[6,7,6],result=1,effects=10,register_words=6,
    root_bytes=["image",CONTEXT_BYTES,CAPTURE_BYTES],readonly=True),
   CAPTURE:dict(parameters=[6,7],result=1,effects=14,register_words=4,
    root_bytes=["actual readable source span",CAPTURE_BYTES]),
   CALLER:dict(parameters=[6,7,6],result=1,effects=14,register_words=6,
    root_bytes=["image",WORKSPACE_BYTES,"actual readable source span"]),
   **{name:dict(parameters=row["parameters"],result=1,effects=row["effects"],register_words=row["register_words"])
    for name,row in helper_composition_binding(original)["helper_exports"].items()},
  },
  roots=dict(workspace_bytes=WORKSPACE_BYTES,workspace_pages=328,
   previous_327_page_capacity=1339392,additional_bytes_over_previous_capacity=896,
   existing_327_page_lease_qualified=False,
   original_context_scratch_reuse_allowed=False,
   scratch_reuse_reason="Original entire mutable context must remain disjoint from the captured read view.",
   original_context=[0,CONTEXT_BYTES],
   capture=[CONTEXT_BYTES,WORKSPACE_BYTES],image="readonly entire real ext2 fixture",
   source="readonly accessible caller-owned ordinary span; no address translation",
   disjoint="entire mutable workspace disjoint from source and image; read roots may alias"),
  borrow_sequence=[
   "Before a borrow: require exact full workspace extent.",
   "Preflight: borrow ctx mut and disjoint capture read; end both before capture.",
   "Capture: borrow only tail mut; end it before old openat.",
   "Resolve: borrow ctx mut and disjoint captured tail read; end both before the full-u64 plan branch.",
   "Publication: read original flags via one ctx child, end it; reborrow exact ctx for the selected original helper."],
  capture=dict(maximum_bytes=4096,maximum_name_bytes=4095,first_nul_stops=True,
   full_provider_objects=["src/linux_string_span_v1.hepta","src/linux_string_copy_v1.hepta"],
   scan="native_linux_strnchr_v1(source,0,4096)",
   copy="native_linux_stpcpy_v1(source[:first_NUL+1],capture)",
   return_success="non-NUL length 0..4095; empty is a successful one-byte capture",
   wrong_destination_shape=-22,missing_nul_after_4096=-36,
   readable_prefix_exhausted_before_4096=-14,inconsistent_provider_return=-5,
   admission_failure_preserves_complete_destination=True,copy_includes_nul=True,
   inconsistent_copy_return_may_leave_private_prefix_written=True,
   inconsistent_copy_return_promises_rollback=False,
   inconsistent_copy_return_excluded_by_bound_complete_provider_semantics=True,
   destination_suffix_after_nul_preserved=True,source_is_never_written=True,
   no_zero_padding=True,no_partial_store_before_scan_and_copy_admission=True),
  error_order=[
   "wrapper workspace shape",
   "exact original context/capture shape, complete bound, full-u64 number, supported low32 flags",
   "exact original readonly FD/OFD capacity and generation admission",
   "real owned-span scan and copy; EFAULT before 4096, ENAMETOOLONG at 4096",
   "complete original prepare and selected publication helper, including empty, start and parent traversal"],
  error_scope="Ordinary provider composition priority; not a claim of Linux getname/user-pointer or syscall integration.",
  mutation=dict(preflight_or_capture_admission_refusal="All original roots and entire workspace unchanged.",
   inconsistent_copy_return="Return EIO before filesystem publication; context unchanged, private capture prefix may be written. No rollback is promised.",
   captured_then_filesystem_refusal="Capture prefix through NUL remains; context changes exactly as original provider contract.",
   successful_capture="Only [CONTEXT_BYTES, CONTEXT_BYTES+length+1) written by capture.",
   physical_access=False),
  prior_r3_caller_alpha_renaming=caller_renaming_binding(),
  helper_composition=helper_composition_binding(original),
  unique_ssa_definitions={rel:unique_ssa_definitions(raw) for rel,raw in outputs.items()},
  source_lineage=lineage,pins={rel:dict(bytes=v[0],sha256=v[1]) for rel,v in PINS.items()},
  sources={rel:dict(bytes=len(raw),sha256=sha(raw)) for rel,raw in outputs.items()},
  preconditions=["Actual source and image are stable readable owned allocations for the complete declared views.",
   "Workspace is an exclusive real writable allocation; no concurrent mutation, unmap or synchronous fault inside admitted views.",
   "HIA disjoint sub-borrows are checked by the unchanged qualified compiler and complete ordinary gate.",
   "A user virtual pointer is opaque and is never dereferenced by this entry."],
  excluded=["current-mm or default-domain permission acquisition","user address translation or privileged transfer",
   "page-table or physical-page access","fault recovery","kernel entry or guest execution",
   "full Linux open/getname acceptance"],original_files_changed=False,
  default_runtime_adopted=False,physical_page_accesses=0,guest_executions=0,
  native_calls=0,full_linux_acceptance="HOLD")
 return outputs,contract

def source_paths():
 return sorted({Path(__file__).resolve(),ROOT/ABI,*(ROOT/rel for rel in PINS),
  ROOT/PREFLIGHT_SOURCE,ROOT/CAPTURE_SOURCE,ROOT/CALLER_SOURCE,
  ROOT/"compatibility/native-linux-string-span-v1-abi.json",
  ROOT/"compatibility/native-linux-string-copy-v1-abi.json"})

def check():
 outputs,contract=compose()
 for rel,raw in outputs.items():assert (ROOT/rel).read_bytes()==raw,rel
 assert (ROOT/ABI).read_bytes()==(json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()
 return contract

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--write",action="store_true");args=p.parse_args()
 outputs,contract=compose();outputs[ABI]=(json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()
 if args.write:
  for rel,raw in outputs.items():
   path=ROOT/rel
   if path.exists():assert path.read_bytes()==raw,("Refuse overwrite",rel)
   else:
    with path.open("xb") as f:f.write(raw)
    path.chmod(0o600)
 check()
 print(json.dumps(dict(status="SOURCE_BOUND",sources=contract["sources"],native_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
