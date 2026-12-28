#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed close_range composition with a separate provider and a 128-function owner."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_ext2_typed_fd_flags_v1 as parent
SOURCE_REL="src/ext2_typed_fd_lifecycle_v1.hepta"
ABI_REL="compatibility/native-ext2-typed-fd-lifecycle-v1-abi.json"
PROVIDER_REL="src/ext2_typed_close_range_provider_v1.hepta"
PROVIDER_ABI_REL="compatibility/native-ext2-typed-close-range-provider-v1-abi.json"
BASE_REL="src/ext2_typed_fd_flags_v1.hepta"
BASE_ABI_REL="compatibility/native-ext2-typed-fd-flags-v1-abi.json"
BASE_SHA256="211b4ccee660f04154bb7c76b6e9b24f392d554dba5f1cdabc50ef8ea0d21424"
RANGE_REL="src/x86_vfs_close_range_syscalls.hepta"
RANGE_SHA256="43ae3ed9f08d31b432b190155de3e27bfbf833d4b700e3f74fc493be577083cc"
EXPORTS=tuple(parent.EXPORTS)
PROVIDER_EXPORT="native_ext2_typed_close_range_v1"
IMPORT=f"import {PROVIDER_EXPORT}(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def functions(source):
 pairs=re.findall(r"^(fn ([A-Za-z_0-9]+)\(.*?^end\n)",source,re.M|re.S)
 result={name:body for body,name in pairs};assert len(result)==len(pairs)>0
 return result
def inputs():
 parent.check()
 base=(ROOT/BASE_REL).read_bytes();helper=(ROOT/RANGE_REL).read_bytes()
 assert sha(base)==BASE_SHA256 and sha(helper)==RANGE_SHA256
 return base.decode(),helper.decode()
def transform(base,helper):
 old,canonical=functions(base),functions(helper)
 assert len(old)==128 and len(canonical)==22
 name="native_ext2_dir_fd_dispatch";dispatch=old[name]
 before=dispatch[dispatch.index("block number("):dispatch.index("block replace_number(")]
 after='''block number(number_image:readbuf,number_context:mutbuf,number_output:mutbuf)
  v103:u64 = const() {"value":0}
  v104:u64 = call(number_context,v103) {"function":"dfo_op_state_at"}
  range_route:u64 = call(v104) {"function":"dfo_fd_route_regular_read_v1"}
  range_lifecycle:u64 = const() {"value":3}
  range_selected:bool = compare.eq(range_route,range_lifecycle)
  branch range_selected lifecycle(number_context) replace_number(number_image,number_context,number_output,v104)
'''
 assert dispatch.count(before)==1
 changed_dispatch=dispatch.replace(before,after)
 selector=old["dfo_fd_route_regular_read_v1"]
 selected_before='  branch v4 read() retained(start_number)\n'
 selected_after='''  branch v4 read() lifecycle_number(start_number)
block lifecycle_number(life_number:u64)
  life_close:u64 = const() {"value":3}
  life_dup:u64 = const() {"value":32}
  life_range:u64 = const() {"value":436}
  life_a:bool = compare.eq(life_number,life_close)
  life_b:bool = compare.eq(life_number,life_dup)
  life_c:bool = compare.eq(life_number,life_range)
  life_ab:bool = bool.or(life_a,life_b)
  life_selected:bool = bool.or(life_ab,life_c)
  branch life_selected lifecycle() retained(life_number)
block lifecycle()
  life_kind:u64 = const() {"value":3}
  ret(life_kind)
'''
 assert selector.count(selected_before)==1
 changed_selector=selector.replace(selected_before,selected_after)
 router=old["dfo_vfs_lifecycle_syscalls"]
 begin=router.index("block number(");end=router.index("block validate(")
 old_number=router[begin:end]
 retained=old_number.replace("number_","retained_").replace(
 "block number(retained_q:readbuf,retained_r:mutbuf,retained_s:mutbuf)\n",
 "block retained_number(retained_q:readbuf,retained_r:mutbuf,retained_s:mutbuf,retained_nr:u64)\n")
 removed='''  retained_zero:u64 = const() {"value":0}
  retained_nr:u64 = call(retained_q,retained_zero) {"function":"dfo_lc_request_at"}
'''
 assert retained.count(removed)==1;retained=retained.replace(removed,"")
 inserted='''block number(number_q:readbuf,number_r:mutbuf,number_s:mutbuf)
  number_zero:u64 = const() {"value":0}
  number_nr:u64 = call(number_q,number_zero) {"function":"dfo_lc_request_at"}
  number_range:u64 = const() {"value":436}
  number_is_range:bool = compare.eq(number_nr,number_range)
  branch number_is_range close_range(number_q,number_r,number_s) retained_number(number_q,number_r,number_s,number_nr)
block close_range(close_range_q:readbuf,close_range_r:mutbuf,close_range_s:mutbuf)
  close_range_code:u64 = call(close_range_q,close_range_r,close_range_s) {"function":"native_ext2_typed_close_range_v1"}
  close_range_return:u32 = int.cast(close_range_code) {"mode":"wrap"}
  ret(close_range_return)
'''+retained
 changed_router=router[:begin]+inserted+router[end:]
 at=base.index("fn ");candidate=base[:at]+IMPORT+base[at:]
 candidate=candidate.replace(dispatch,changed_dispatch).replace(router,changed_router).replace(selector,changed_selector)
 now=functions(candidate);assert set(now)==set(old) and len(now)==128
 for n,body in old.items():
  assert now[n]==(changed_dispatch if n==name else changed_router if n=="dfo_vfs_lifecycle_syscalls" else changed_selector if n=="dfo_fd_route_regular_read_v1" else body),n
 assert candidate.replace(changed_dispatch,dispatch).replace(changed_router,router).replace(changed_selector,selector).replace(IMPORT,"")==base
 names=sorted(canonical,key=len,reverse=True);pattern="|".join(map(re.escape,names))
 renamed="".join(re.sub(r"\b("+pattern+r")\b",lambda m:"dcr1_"+m[0],body) for body in canonical.values())
 wrapper='''fn native_ext2_typed_close_range_v1(start_q:readbuf,start_r:mutbuf,start_s:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_q:readbuf,start_r:mutbuf,start_s:mutbuf)
  start_code:u32 = call(start_q,start_r,start_s) {"function":"dcr1_vfs_close_range_syscalls"}
  start_result:u64 = int.cast(start_code) {"mode":"wrap"}
  ret(start_result)
end
'''
 provider="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+PROVIDER_EXPORT+")\n"+wrapper+renamed
 pf=functions(provider);assert len(pf)==23 and "import " not in provider
 for n,body in canonical.items():
  assert re.sub(r"\bdcr1_("+pattern+r")\b",lambda m:m[1],pf["dcr1_"+n])==body,n
 proof=dict(functions=128,provider_functions=23,parent_functions=128,unchanged_complete_parent_functions=125,
  changed_parent_functions=[name,"dfo_vfs_lifecycle_syscalls","dfo_fd_route_regular_read_v1"],complete_parent_source_inverse=True,
  complete_close_range_function_inverses=True,renamed_complete_canonical_functions=22,
  retained_run_lifecycle_and_refresh=True,original_exports_preserved=True,added_import=PROVIDER_EXPORT)
 return candidate,provider,proof
def metadata(candidate,provider,proof):
 common=dict(profile="hepta.hia.program.disjoint.v1",parameter_codes=[6,7,7],result=1,effects=14,
  register_words=6,contract=1,default_runtime_integrated=False,full_linux_acceptance="HOLD")
 ident=lambda p,s:dict(path=p,bytes=len(s.encode()),sha256=sha(s.encode()))
 original=dict(path=RANGE_REL,sha256=RANGE_SHA256)
 pabi=dict(common,schema="heptakernel.ext2-typed-close-range-provider-v1.abi",
  parameters=["request:readbuf","reply:mutbuf","canonical:mutbuf"],root_bytes=[128,96,8992],
  exports=[PROVIDER_EXPORT],imports=[],source=ident(PROVIDER_REL,provider),canonical_source=original,
  functions=23,complete_canonical_function_inverses=22,
  return_contract="u64 0 after handling; u64 1 for invalid root shape or syscall number",
  syscall_result="signed errno as u64 in normalized 96-byte reply")
 abi=dict(common,schema="heptakernel.ext2-typed-fd-lifecycle-v1.abi",
  parameters=["image:readbuf","context:mutbuf","output:mutbuf"],exports=list(EXPORTS),
  imports=json.loads((ROOT/BASE_ABI_REL).read_text())["imports"]+[dict(name=PROVIDER_EXPORT,
   parameters=[6,7,7],result=1,register_words=6,effects=14,contract=1,source_call_sites=1)],
  source=ident(SOURCE_REL,candidate),provider_source=pabi["source"],
  parent_source=dict(path=BASE_REL,sha256=BASE_SHA256),canonical_source=original,derivation=proof,
  context_bytes=1336192,output_bytes=4096,canonical=[704,8992],typed_rows=[192,512],mirror=[9696,8992],reply=[18688,96],
  composition=dict(objects=8,exports=12,records=20,relocations=8,metadata_bytes=6656),
  close_range=dict(arguments="low32 at request offsets 24,32,40",supported_flags=[0,4],unsupported_flags=[2,6],
   invalid="unknown low32 flags or first>last: EINVAL",unshare="known UNSHARE bit: EOPNOTSUPP",
   common_guard="exact roots and complete owner/typed/mirror guard precede routing",
   close="ignore holes; preflight all selected FD generations and aggregate OFD decrements",
   cloexec="only selected live FD_CLOEXEC bits change, without FD/OFD generation increments",
   refresh="original run_lifecycle and refresh synchronize typed rows and complete mirror",
   error="canonical/typed/mirror preserved; normalized 96-byte reply may change"),
  image_and_output="unchanged for close_range on every outcome",exclusive_owner_required=True,
  inherited_graph_must_be_recompiled=True)
 return abi,pabi
def source_paths():
 return sorted(set(parent.source_paths())|{ROOT/p for p in
  (SOURCE_REL,ABI_REL,PROVIDER_REL,PROVIDER_ABI_REL,BASE_REL,BASE_ABI_REL,RANGE_REL)}|{Path(__file__).resolve()})
def check():
 a,b=inputs();c,p,proof=transform(a,b);abi,pabi=metadata(c,p,proof)
 assert (ROOT/SOURCE_REL).read_text()==c and (ROOT/PROVIDER_REL).read_text()==p
 assert json.loads((ROOT/ABI_REL).read_text())==abi
 assert json.loads((ROOT/PROVIDER_ABI_REL).read_text())==pabi
 return dict(status="PASS",source_sha256=sha(c.encode()),provider_sha256=sha(p.encode()),**proof)
def main():
 p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group(required=True)
 g.add_argument("--write",action="store_true");g.add_argument("--check",action="store_true");a=p.parse_args()
 if a.write:
  b,h=inputs();c,v,proof=transform(b,h);abi,pabi=metadata(c,v,proof)
  for path,value in ((SOURCE_REL,c),(PROVIDER_REL,v),(ABI_REL,json.dumps(abi,indent=2,sort_keys=True)+"\n"),
                     (PROVIDER_ABI_REL,json.dumps(pabi,indent=2,sort_keys=True)+"\n")):(ROOT/path).write_text(value)
 print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
