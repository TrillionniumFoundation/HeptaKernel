#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the existing typed owner with descriptor-local F_SETFD semantics."""
from __future__ import annotations
import argparse,copy,hashlib,json,re,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_ext2_regular_fd_read_dispatch_v1 as parent
SOURCE_REL="src/ext2_typed_fd_flags_v1.hepta"
ABI_REL="compatibility/native-ext2-typed-fd-flags-v1-abi.json"
AUTHOR_REL="tools/author_ext2_typed_fd_flags_v1.py"
PARENT_SOURCE="src/ext2_regular_fd_read_dispatch_v1.hepta"
PARENT_ABI="compatibility/native-ext2-regular-fd-read-dispatch-v1-abi.json"
PARENT_SOURCE_GIT="aa57a3ba938a8b717dcedc255b97a7bc597a1bc8"
PARENT_ABI_GIT="52ffc478709e3de2893e3d1d2de1bd5c22e8722a"
EXPORTS=tuple(parent.EXPORTS)
HELPER=""
CHANGES=[["native_ext2_dir_fd_dispatch","  v172:u64 = const() {\"value\":4294967295}\n  v173:u64 = bit.and(v171,v172)\n  v174:u64 = const() {\"value\":1}\n  v175:bool = compare.eq(v173,v174)\n","  v172:u64 = const() {\"value\":4294967295}\n  v173:u64 = bit.and(v171,v172)\n  v174:u64 = const() {\"value\":1}\n  flags_v1_operation:u64 = int.sub.wrap(v173,v174)\n  v175:bool = compare.le(flags_v1_operation,v174)\n"],["dfo_vfs_dense_seek_syscalls","  flags_command__mask:u64 = const() {\"value\":4294967295}\n  flags_command__command:u64 = bit.and(flags_command__raw,flags_command__mask)\n  flags_command__getfd:u64 = const() {\"value\":1}\n  flags_command__allowed:bool = compare.eq(flags_command__command,flags_command__getfd)\n","  flags_command__mask:u64 = const() {\"value\":4294967295}\n  flags_command__command:u64 = bit.and(flags_command__raw,flags_command__mask)\n  flags_command__getfd:u64 = const() {\"value\":1}\n  flags_command__operation:u64 = int.sub.wrap(flags_command__command,flags_command__getfd)\n  flags_command__allowed:bool = compare.le(flags_command__operation,flags_command__getfd)\n"],["dfo_vf_fd_flags","  saved_op:u64 = const() {\"value\":0}\n  saved_arg:u64 = const() {\"value\":0}\n","  flags_v1_command_at:usize = const() {\"value\":32}\n  flags_v1_raw_command:u64 = call(dq,flags_v1_command_at) {\"function\":\"dfo_vf_read_request_u64\"}\n  flags_v1_command:u64 = bit.and(flags_v1_raw_command,saved_mask)\n  flags_v1_one:u64 = const() {\"value\":1}\n  saved_op:u64 = int.sub.wrap(flags_v1_command,flags_v1_one)\n  flags_v1_argument_at:usize = const() {\"value\":40}\n  saved_arg:u64 = call(dq,flags_v1_argument_at) {\"function\":\"dfo_vf_read_request_u64\"}\n"]]
def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def functions(raw):
 text=raw.decode() if isinstance(raw,bytes) else raw
 return {m.group(1):m.group(0) for m in re.finditer(r"^fn (\w+)\([^\n]*\n.*?^end\n",text,re.M|re.S)}
def original(root=ROOT):
 root=Path(root);source=(root/PARENT_SOURCE).read_bytes();abi=(root/PARENT_ABI).read_bytes()
 assert identity(source)["git_blob"]==PARENT_SOURCE_GIT and len(source)==244244
 assert identity(abi)["git_blob"]==PARENT_ABI_GIT and len(abi)==42214
 return source,abi
def derive(source):
 text=source.decode()
 for name,before,after in CHANGES:
  assert text.count(before)==1 and before in functions(source)[name]
  text=text.replace(before,after,1)
 candidate=(text.rstrip()+"\n"+HELPER).encode()
 before_f,after_f=functions(source),functions(candidate)
 changed={name for name,_,_ in CHANGES}
 assert len(before_f)==128 and len(after_f)==128
 assert set(after_f)==set(before_f)
 assert {name for name in before_f if before_f[name]!=after_f[name]}==changed
 assert sum(before_f[name]==after_f[name] for name in before_f)==125
 restored=candidate.decode().removesuffix(HELPER)
 for name,before,after in reversed(CHANGES):
  assert restored.count(after)==1
  restored=restored.replace(after,before,1)
 assert restored.encode()==source
 return candidate
def abi_document(source,raw_abi):
 abi=copy.deepcopy(json.loads(raw_abi));candidate=derive(source)
 abi["schema"]="heptakernel.native-ext2-typed-fd-flags-v1-abi.v1"
 abi["source"]={"path":SOURCE_REL,**identity(candidate)}
 abi["fd_flags_v1_parent"]={"source":{"path":PARENT_SOURCE,**identity(source)},
  "abi":{"path":PARENT_ABI,**identity(raw_abi)}}
 abi["derived_from"]={"source":PARENT_SOURCE,"source_identity":identity(source),
  "abi":PARENT_ABI,"abi_identity":identity(raw_abi),
  "original_function_count":128,"candidate_function_count":128,
  "preserved_complete_functions":125,
  "modified_original_functions":[name for name,_,_ in CHANGES],
  "added_functions":[],
  "complete_module_inverse_required":True,"exports_imports_and_root_shapes_unchanged":True}
 abi["dispatch"]["72"]="Low32 F_GETFD=1 and F_SETFD=2. Descriptor lookup precedes command support. F_SETFD stores argument bit zero only in that FD's close-on-exec sidecar and canonical mirror; shared OFD state is unchanged. Other commands retain EOPNOTSUPP."
 abi["excluded"]=[x.replace("fcntl beyond F_GETFD","fcntl beyond F_GETFD/F_SETFD") for x in abi["excluded"]]
 abi["fd_flags_v1"]={
  "linux_commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  "linux_sources":{"fs/fcntl.c":"9b71bc9d71d1591c16ed106384d6f07a18883d05",
   "include/uapi/asm-generic/fcntl.h":"883cfd7de2effaf9c8d1c0e7bf190c8bad1b5639"},
  "normalized_argument_fields":{"fd":"request+24 low32","command":"request+32 low32","argument":"request+40 full64; only bit0 used"},
  "operations":{"1":"F_GETFD","2":"F_SETFD"},
  "shared_ofd_flag":False,"increments_fd_generation":False,"increments_ofd_generation":False,
  "close_on_exec_performed":False,"unknown_argument_bits_ignored":True,
  "mutable_bytes":"Original private reply plus selected canonical FD flag word and mirrored copy; original refresh retains all typed rows and all OFDs.",
  "same_value_write":"Allowed ordinary write; no read-only/no-store promise.",
  "caller_exclusive_owner":True,"physical_or_concurrent_authority":False,
  "native_calls":0,"native_execution_recorded_separately":True,
  "fresh_whole_graph_stack_required":True}
 abi["ordinary_payload_capacity"]=parent.parent.module_capacity(candidate.decode())
 abi["default_runtime_integrated"]=False;abi["full_linux_acceptance"]="HOLD"
 return abi
def abi_bytes(source,raw_abi):
 return (json.dumps(abi_document(source,raw_abi),indent=2,sort_keys=True)+"\n").encode()
def source_paths(root=ROOT):
 root=Path(root)
 return sorted(set(parent.source_paths(root))|{root/p for p in (SOURCE_REL,ABI_REL,AUTHOR_REL)})
def check(root=ROOT):
 source,raw_abi=original(root);candidate=derive(source)
 assert (Path(root)/SOURCE_REL).read_bytes()==candidate
 assert (Path(root)/ABI_REL).read_bytes()==abi_bytes(source,raw_abi)
 parent.check(root)
 return dict(status="SOURCE_PASS",source=identity(candidate),functions=128,
  unchanged_complete_parent_functions=125,changed_complete_functions=[name for name,_,_ in CHANGES],
  added_functions=[],complete_source_inverse=True,
  original_exports=list(EXPORTS),original_imports_preserved=True,
  default_runtime_integrated=False,full_linux_acceptance="HOLD")
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--check",action="store_true");args=parser.parse_args()
 source,raw_abi=original()
 if not args.check:
  (ROOT/SOURCE_REL).write_bytes(derive(source));(ROOT/ABI_REL).write_bytes(abi_bytes(source,raw_abi))
 print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
