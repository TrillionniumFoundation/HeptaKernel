#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Add bounded shared-OFD status flags to the complete typed descriptor owner."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_ext2_typed_fd_lifecycle_v1 as parent
SOURCE_REL="src/ext2_typed_status_flags_v1.hepta"
ABI_REL="compatibility/native-ext2-typed-status-flags-v1-abi.json"
PROVIDER_REL="src/ext2_typed_status_flags_provider_v1.hepta"
PROVIDER_ABI_REL="compatibility/native-ext2-typed-status-flags-provider-v1-abi.json"
BASE_REL=parent.SOURCE_REL
BASE_ABI_REL=parent.ABI_REL
BASE_SHA256="bc93d4f2d4e54db6dc3b9c1ebbdbda8eae4b4f7bc3a3d8f662168cff0498e3a0"
FLAGS_REL="src/x86_vfs_status_flags_syscalls.hepta"
FLAGS_SHA256="a2e29f191442b21f3e7651b21f6035d21e5efdf88e5987132afc72be6deebfb5"
EXPORTS=tuple(parent.EXPORTS)
PROVIDER_EXPORT="native_ext2_typed_status_flags_v1"
IMPORT=f"import {PROVIDER_EXPORT}(mutbuf) -> (u64) effects(read,write,trap)\n"
HELPER_ROOTS=("dfo_bound","dfo_lookup","dfo_refresh","dfo_op_state_at")
PREFIX="sts1_"
WRAPPER='''fn native_ext2_typed_status_flags_v1(start_context:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_context:mutbuf)
  start_size:usize = buffer.len(start_context)
  start_expected:usize = const() {"value":1336192}
  start_shape:bool = compare.eq(start_size,start_expected)
  branch start_shape bound(start_context) invalid()
block bound(bound_context:mutbuf)
  bound_good:bool = call(bound_context) {"function":"sts1_dfo_bound"}
  branch bound_good number(bound_context) bad()
block number(number_context:mutbuf)
  number_at:u64 = const() {"value":0}
  number_value:u64 = call(number_context,number_at) {"function":"sts1_dfo_op_state_at"}
  number_expected:u64 = const() {"value":72}
  number_good:bool = compare.eq(number_value,number_expected)
  branch number_good lookup(number_context) nosys()
block lookup(lookup_context:mutbuf)
  lookup_at:u64 = const() {"value":24}
  lookup_fd:u64 = call(lookup_context,lookup_at) {"function":"sts1_dfo_op_state_at"}
  lookup_index:u64 = call(lookup_context,lookup_fd) {"function":"sts1_dfo_lookup"}
  lookup_limit:u64 = const() {"value":8}
  lookup_live:bool = compare.lt(lookup_index,lookup_limit)
  branch lookup_live command(lookup_context,lookup_index) badfd()
block command(command_context:mutbuf,command_index:u64)
  command_at:u64 = const() {"value":32}
  command_raw:u64 = call(command_context,command_at) {"function":"sts1_dfo_op_state_at"}
  command_mask:u64 = const() {"value":4294967295}
  command_value:u64 = bit.and(command_raw,command_mask)
  command_three:u64 = const() {"value":3}
  command_four:u64 = const() {"value":4}
  command_get:bool = compare.eq(command_value,command_three)
  command_set:bool = compare.eq(command_value,command_four)
  command_known:bool = bool.or(command_get,command_set)
  branch command_known mode(command_context,command_index,command_get) unsupported()
block mode(mode_context:mutbuf,mode_index:u64,mode_get:bool)
  branch mode_get invoke(mode_context) kind(mode_context,mode_index)
block kind(kind_context:mutbuf,kind_index:u64)
  kind_width:u64 = const() {"value":64}
  kind_delta:u64 = int.mul.wrap(kind_index,kind_width)
  kind_base:u64 = const() {"value":192}
  kind_at:u64 = int.add.wrap(kind_base,kind_delta)
  kind_value:u64 = call(kind_context,kind_at) {"function":"sts1_dfo_op_state_at"}
  kind_resident:u64 = const() {"value":1}
  kind_mutable:bool = compare.eq(kind_value,kind_resident)
  branch kind_mutable invoke(kind_context) immutable_flags(kind_context)
block immutable_flags(immutable_context:mutbuf)
  immutable_at:u64 = const() {"value":40}
  immutable_raw:u64 = call(immutable_context,immutable_at) {"function":"sts1_dfo_op_state_at"}
  immutable_append:u64 = const() {"value":1024}
  immutable_requested:u64 = bit.and(immutable_raw,immutable_append)
  immutable_zero:u64 = const() {"value":0}
  immutable_allowed:bool = compare.eq(immutable_requested,immutable_zero)
  branch immutable_allowed invoke(immutable_context) unsupported()
block invoke(invoke_context:mutbuf)
  invoke_request_at:usize = const() {"value":0}
  invoke_request_size:usize = const() {"value":128}
  invoke_request:readbuf = borrow.read_range(invoke_context,invoke_request_at,invoke_request_size)
  invoke_reply_at:usize = const() {"value":18688}
  invoke_reply_size:usize = const() {"value":96}
  invoke_reply:mutbuf = borrow.mut_range(invoke_context,invoke_reply_at,invoke_reply_size)
  invoke_state_at:usize = const() {"value":704}
  invoke_state_size:usize = const() {"value":8992}
  invoke_state:mutbuf = borrow.mut_range(invoke_context,invoke_state_at,invoke_state_size)
  invoke_status:u32 = call(invoke_request,invoke_reply,invoke_state) {"function":"sts1_vfs_status_flags_syscalls"}
  _ = loan.end(invoke_state)
  _ = loan.end(invoke_reply)
  _ = loan.end(invoke_request)
  invoke_zero:u32 = const() {"value":0}
  invoke_handled:bool = compare.eq(invoke_status,invoke_zero)
  branch invoke_handled published(invoke_context) bad()
block published(published_context:mutbuf)
  published_refresh:u32 = call(published_context) {"function":"sts1_dfo_refresh"}
  published_reply_at:u64 = const() {"value":18688}
  published_result:u64 = call(published_context,published_reply_at) {"function":"sts1_dfo_op_state_at"}
  ret(published_result)
block invalid()
  invalid_result:u64 = const() {"value":18446744073709551594}
  ret(invalid_result)
block bad()
  bad_result:u64 = const() {"value":18446744073709551611}
  ret(bad_result)
block badfd()
  badfd_result:u64 = const() {"value":18446744073709551607}
  ret(badfd_result)
block nosys()
  nosys_result:u64 = const() {"value":18446744073709551578}
  ret(nosys_result)
block unsupported()
  unsupported_result:u64 = const() {"value":18446744073709551521}
  ret(unsupported_result)
end
'''
def sha(raw):return hashlib.sha256(raw).hexdigest()
def functions(source):return parent.functions(source)
def inputs():
 parent.check()
 base=(ROOT/BASE_REL).read_bytes();flags=(ROOT/FLAGS_REL).read_bytes()
 assert sha(base)==BASE_SHA256 and sha(flags)==FLAGS_SHA256
 return base.decode(),flags.decode()
def helper_closure(original):
 selected=set();pending=list(HELPER_ROOTS)
 while pending:
  name=pending.pop()
  if name in selected:continue
  assert name in original,name
  selected.add(name);pending.extend(re.findall(r'"function":"(\w+)"',original[name]))
 return {name:body for name,body in original.items() if name in selected}
def transform(base,flags):
 original,canonical=functions(base),functions(flags)
 assert len(original)==128 and len(canonical)==15
 dispatch=original["native_ext2_dir_fd_dispatch"]
 before='  branch v175 regular_seek(fcntl_context) unsupported()\n'
 after='''  branch v175 regular_seek(fcntl_context) status_flags(fcntl_context)
block status_flags(status_context:mutbuf)
  status_result:u64 = call(status_context) {"function":"native_ext2_typed_status_flags_v1"}
  ret(status_result)
'''
 assert dispatch.count(before)==1
 changed=dispatch.replace(before,after);offset=base.index("fn ")
 candidate=(base[:offset]+IMPORT+base[offset:]).replace(dispatch,changed)
 current=functions(candidate)
 assert len(current)==128 and set(current)==set(original)
 assert sum(current[n]==body for n,body in original.items())==127
 assert candidate.replace(changed,dispatch).replace(IMPORT,"")==base
 inherited=helper_closure(original)
 assert len(inherited)==19 and not(set(inherited)&set(canonical))
 combined=dict(inherited,**canonical)
 names="|".join(map(re.escape,sorted(combined,key=len,reverse=True)))
 renamed="".join(re.sub(r"\b("+names+r")\b",lambda m:PREFIX+m[0],body) for body in combined.values())
 provider="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+PROVIDER_EXPORT+")\n"+WRAPPER+renamed
 pf=functions(provider);assert len(pf)==35 and "import " not in provider
 for name,body in combined.items():
  assert re.sub(r"\b"+PREFIX+"("+names+r")\b",lambda m:m[1],pf[PREFIX+name])==body,name
 assert all(name in pf for body in pf.values() for name in re.findall(r'"function":"(\w+)"',body))
 proof=dict(functions=128,provider_functions=35,parent_functions=128,unchanged_complete_parent_functions=127,
  changed_parent_functions=["native_ext2_dir_fd_dispatch"],complete_parent_source_inverse=True,
  complete_status_function_inverses=15,complete_owner_helper_inverses=19,
  copied_owner_helper_names=list(inherited),retained_fd_flags_and_close_range=True,
  original_exports_preserved=True,added_import=PROVIDER_EXPORT)
 return candidate,provider,proof
def metadata(candidate,provider,proof):
 ident=lambda p,s:dict(path=p,bytes=len(s.encode()),sha256=sha(s.encode()))
 common=dict(profile="hepta.hia.program.disjoint.v1",result=1,effects=14,contract=1,
  default_runtime_integrated=False,full_linux_acceptance="HOLD")
 operations=dict(number="full u64 72",fd="low32 request+24",command="low32 request+32",
  argument="low32 request+40; F_GETFL ignores it",getfl="(canonical access - 1) | 32768 | canonical append",
  resident_setfl="Only O_APPEND=1024 changes. Changed flags increment the selected shared OFD epoch once; no-op retains the epoch.",
  unrepresented_mask=280576,
  unrepresented="O_NONBLOCK, O_DIRECT and O_NOATIME refuse EOPNOTSUPP without canonical mutation.",
  immutable_ext2="Kinds 2 and 3 require zero status in all existing consumers. APPEND requests refuse EOPNOTSUPP before reply mutation; non-APPEND requests use the canonical provider.",
  ignored="Bits outside the bounded SETFL profile are ignored; access and FD_CLOEXEC remain unchanged.",
  exhausted="A resident change at U64MAX epoch refuses EOVERFLOW; no-op succeeds.",
  ordering="Shape and complete owner guard, full number, live descriptor, command, typed invariant, canonical operation, refresh.",
  refresh="Exact retained owner refresh updates each live typed OFD epoch and copies the complete canonical mirror after every handled canonical return.",
  errors="Shape/owner/number/FD/unknown-command/typed-APPEND refusals preserve the entire context. Canonical errors publish a zero-padded 96-byte reply.",
  linux_gaps=["Immutable ext2 APPEND refusal","Unrepresented SETFL flags","Bounded epoch exhaustion","No O_DIRECTORY/O_NOFOLLOW open-status representation"])
 pabi=dict(common,schema="heptakernel.ext2-typed-status-flags-provider-v1.abi",
  parameters=["context:mutbuf"],parameter_codes=[7],register_words=2,root_bytes=[1336192],
  exports=[PROVIDER_EXPORT],imports=[],source=ident(PROVIDER_REL,provider),operations=operations,
  owner_helper_source=dict(path=BASE_REL,sha256=BASE_SHA256),canonical_source=dict(path=FLAGS_REL,sha256=FLAGS_SHA256),
  complete_owner_helper_inverses=19,complete_status_function_inverses=15,
  exclusive_owner_required=True,concurrent_atomicity_claimed=False)
 previous=json.loads((ROOT/BASE_ABI_REL).read_text())
 abi=dict(common,schema="heptakernel.ext2-typed-status-flags-v1.abi",
  parameters=previous["parameters"],parameter_codes=[6,7,7],register_words=6,exports=list(EXPORTS),
  imports=previous["imports"]+[dict(name=PROVIDER_EXPORT,parameters=[7],result=1,
   register_words=2,effects=14,contract=1,source_call_sites=1)],
  source=ident(SOURCE_REL,candidate),provider_source=pabi["source"],
  parent_source=dict(path=BASE_REL,sha256=BASE_SHA256),derivation=proof,
  context_bytes=1336192,output_bytes=4096,canonical=[704,8992],typed_rows=[192,512],mirror=[9696,8992],reply=[18688,96],
  composition=dict(objects=9,exports=13,records=22,relocations=9,metadata_bytes=7328),
  operations=operations,image_and_output="unchanged for every status-flags outcome",
  exclusive_owner_required=True,inherited_graph_must_be_recompiled=True,fresh_whole_graph_stack_required=True)
 return abi,pabi
def source_paths():
 return sorted(set(parent.source_paths())|{ROOT/p for p in
  (SOURCE_REL,ABI_REL,PROVIDER_REL,PROVIDER_ABI_REL,BASE_REL,BASE_ABI_REL,FLAGS_REL)}|{Path(__file__).resolve()})
def check():
 base,flags=inputs();candidate,provider,proof=transform(base,flags);abi,pabi=metadata(candidate,provider,proof)
 assert (ROOT/SOURCE_REL).read_text()==candidate and (ROOT/PROVIDER_REL).read_text()==provider
 assert json.loads((ROOT/ABI_REL).read_text())==abi
 assert json.loads((ROOT/PROVIDER_ABI_REL).read_text())==pabi
 return dict(status="SOURCE_PASS",source_sha256=sha(candidate.encode()),provider_sha256=sha(provider.encode()),**proof)
def main():
 parser=argparse.ArgumentParser(description=__doc__);choice=parser.add_mutually_exclusive_group(required=True)
 choice.add_argument("--write",action="store_true");choice.add_argument("--check",action="store_true")
 args=parser.parse_args()
 if args.write:
  base,flags=inputs();candidate,provider,proof=transform(base,flags);abi,pabi=metadata(candidate,provider,proof)
  for path,value in ((SOURCE_REL,candidate),(PROVIDER_REL,provider),
   (ABI_REL,json.dumps(abi,indent=2,sort_keys=True)+"\n"),
   (PROVIDER_ABI_REL,json.dumps(pabi,indent=2,sort_keys=True)+"\n")):(ROOT/path).write_text(value)
 print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
