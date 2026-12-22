#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author domain-aware planning with complete current-state admission."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/default_task_domain_usercopy_plan_v1.hepta"
ABI=ROOT/"compatibility/default-task-domain-usercopy-plan-v1-abi.json"
EXPORT="native_disk_init_usercopy_plan"
BIND="native_default_task_domain_usercopy_bind_v1"
IMPORT="native_default_task_domain_owner_check"
PINS={'src/disk_init_usercopy_plan.hepta': (73856, '0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe', 'dabdd479d73fa36fde6d017b66b3b20a0433a980'), 'compatibility/disk-init-usercopy-plan-abi.json': (11259, '1fd9b059a1cfd12643a25b540d98db80e41298c79438c335dd0015b72be09bff', 'db1311d1e50ba90c8059f2c4bef9d45a15650a5c'), 'src/default_task_domain_vm_state.hepta': (49989, '087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e', '185b4bce5a2c207d92be134c45857be63121bf90'), 'compatibility/default-task-domain-vm-state-abi.json': (77854, 'ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214', '6dcce536cdcec1aae2a44b860c13639c4e542e80'), 'src/default_task_domain_owner_v2.hepta': (71384, '393f2ec0923032c30679b03d4ed69e4aff86f5eeab73721b116f532066d4b18a', '270784cd01bd101c4e956a35be3cba081d08eb11'), 'compatibility/default-task-domain-owner-v2-abi.json': (4611, '8d70a02b18e9a5b53288d94de9fe867960b551b298c66336cb322be838dcefdb', 'a574a9cfcbed106bb37ad19deb2877a665d88de3')}
OLD_PLAN="src/disk_init_usercopy_plan.hepta"
VM_STATE="src/default_task_domain_vm_state.hepta"
OLD_FUNCTIONS=("native_disk_init_usercopy_plan","uc_initial_index","uc_page","uc_record","uc_publish","ac_read","ac_write")
VM_ROOTS=("dc_admit","dc_empty","dc_copy")
CONFIG_CACHE=57344
PLAN_MAGIC=int.from_bytes(b"HKDCP001","little")
NEW_OWNER='fn uc_owners(owners:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(owners:readbuf)\n  du_cache_at:usize = const() {"value":57344}\n  du_cache_bytes:usize = const() {"value":64}\n  du_config:readbuf = borrow.read_range(owners,du_cache_at,du_cache_bytes)\n  du_prefix_at:usize = const() {"value":0}\n  du_prefix_bytes:usize = const() {"value":57344}\n  du_prefix:readbuf = borrow.read_range(owners,du_prefix_at,du_prefix_bytes)\n  du_status:u64 = call(du_config,du_prefix) {"function":"dc_admit"}\n  _ = loan.end(du_prefix)\n  _ = loan.end(du_config)\n  du_zero:u64 = const() {"value":0}\n  du_good:bool = compare.eq(du_status,du_zero)\n  ret(du_good)\nend\n'
NEW_BIND='fn native_default_task_domain_usercopy_bind_v1(config:readbuf,owners:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(config:readbuf,owners:mutbuf)\n  db_config_length:usize = buffer.len(config)\n  db_config_expected:usize = const() {"value":64}\n  db_config_ok:bool = compare.eq(db_config_length,db_config_expected)\n  db_owner_length:usize = buffer.len(owners)\n  db_owner_expected:usize = const() {"value":65600}\n  db_owner_ok:bool = compare.eq(db_owner_length,db_owner_expected)\n  db_shape:bool = bool.and(db_config_ok,db_owner_ok)\n  branch db_shape admission(config,owners) invalid()\nblock admission(a_config:readbuf,a_owners:mutbuf)\n  db_prefix_at:usize = const() {"value":0}\n  db_prefix_bytes:usize = const() {"value":57344}\n  db_prefix:readbuf = borrow.read_range(a_owners,db_prefix_at,db_prefix_bytes)\n  db_status:u64 = call(a_config,db_prefix) {"function":"dc_admit"}\n  _ = loan.end(db_prefix)\n  db_zero:u64 = const() {"value":0}\n  db_admitted:bool = compare.eq(db_status,db_zero)\n  branch db_admitted empty(a_config,a_owners) refused(db_status)\nblock empty(e_config:readbuf,e_owners:mutbuf)\n  db_cache_at:usize = const() {"value":57344}\n  db_cache_bytes:usize = const() {"value":64}\n  db_cache_read:readbuf = borrow.read_range(e_owners,db_cache_at,db_cache_bytes)\n  db_is_empty:bool = call(db_cache_read) {"function":"dc_empty"}\n  _ = loan.end(db_cache_read)\n  branch db_is_empty copy(e_config,e_owners) busy()\nblock copy(c_config:readbuf,c_owners:mutbuf)\n  db_target_at:usize = const() {"value":57344}\n  db_target_bytes:usize = const() {"value":64}\n  db_target:mutbuf = borrow.mut_range(c_owners,db_target_at,db_target_bytes)\n  db_copied:u64 = call(c_config,db_target) {"function":"dc_copy"}\n  _ = loan.end(db_target)\n  ret(db_copied)\nblock refused(refusal:u64)\n  ret(refusal)\nblock invalid()\n  db_invalid:u64 = const() {"value":18446744073709551594}\n  ret(db_invalid)\nblock busy()\n  db_busy:u64 = const() {"value":18446744073709551600}\n  ret(db_busy)\nend\n'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def require(value,message):
 if not value:raise ValueError(message)
def functions(raw):
 rows=list(re.finditer(rb"(?ms)^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n",raw))
 names=[m.group(1).decode() for m in rows]
 require(names==[n.decode() for n in re.findall(rb"(?m)^fn ([A-Za-z0-9_]+)\(",raw)] and len(names)==len(set(names)),"Complete unique function inventory")
 return {m.group(1).decode():m.group(0) for m in rows}
def inputs():
 contents={};rows=[]
 for name,(size,digest,git) in PINS.items():
  raw=(ROOT/name).read_bytes()
  require((len(raw),sha(raw),blob(raw))==(size,digest,git),"Pinned input differs: "+name)
  contents[name]=raw;rows.append(dict(path=name,bytes=size,sha256=digest,git_blob=git))
 return contents,rows
def complete_closure(all_functions,roots):
 reached=set();external=set()
 def visit(name):
  if name not in all_functions:external.add(name);return
  if name in reached:return
  reached.add(name)
  for target in re.findall(rb'"function":"([^"]+)"',all_functions[name]):visit(target.decode())
 for name in roots:visit(name)
 return tuple(name for name in all_functions if name in reached),external
def replacement(raw,old,new):
 require(raw.count(old)==1 and old!=new,"Unique complete-line replacement")
 return raw.replace(old,new,1)
def changes():
 return {
 "uc_initial_index":(
  (b'  uc_v214:u64 = const() {"value":1}\n',b'  uc_v214:u64 = const() {"value":0}\n'),
  (b'  uc_v217:u64 = const() {"value":0}\n',b'  uc_v217:u64 = const() {"value":1}\n')),
 "uc_page":(
  (b'  uc_v240:u64 = const() {"value":53440}\n',b'  uc_v240:u64 = const() {"value":41088}\n'),
  (b'  uc_v246:u64 = const() {"value":1}\n',b'  uc_v246:u64 = const() {"value":0}\n'),
  (b'  uc_v254:u64 = const() {"value":1}\n',b'  uc_v254:u64 = const() {"value":0}\n')),
 "uc_publish":(
  (b'  uc_v432:u64 = const() {"value":3544386028025760584}\n',
   ('  uc_v432:u64 = const() {"value":'+str(PLAN_MAGIC)+'}\n').encode()),)}
def generate():
 content,pinned=inputs()
 old=functions(content[OLD_PLAN]);vm=functions(content[VM_STATE])
 retained,external=complete_closure(vm,VM_ROOTS)
 require(len(retained)==19 and external=={IMPORT},"Exact complete domain-state dependency closure")
 altered={};proof={};recipes=changes()
 for name in OLD_FUNCTIONS:
  before=old[name];after=before
  for a,b in recipes.get(name,()):after=replacement(after,a,b)
  inverse=after
  for a,b in reversed(recipes.get(name,())):inverse=replacement(inverse,b,a)
  require(inverse==before,"Full derived function inverse: "+name)
  altered[name]=after
  proof[name]=dict(original_bytes=len(before),original_sha256=sha(before),
     derived_bytes=len(after),derived_sha256=sha(after),unchanged=before==after,
     complete_inverse_equal=True,
     changed_lines=[dict(original=a.decode().rstrip(),derived=b.decode().rstrip()) for a,b in recipes.get(name,())])
 source=(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+
  EXPORT.encode()+b","+BIND.encode()+b")\nimport "+IMPORT.encode()+
  b"(readbuf,readbuf) -> (u64) effects(read,trap)\n"+
  altered[EXPORT]+NEW_BIND.encode()+NEW_OWNER.encode()+
  b"".join(altered[n] for n in OLD_FUNCTIONS if n!=EXPORT)+
  b"".join(vm[n] for n in retained))
 fs=functions(source)
 require(len(fs)==28,"Complete 28-function component")
 for name in retained:require(fs[name]==vm[name],"Retained complete VM-state helper: "+name)
 targets={m.decode() for m in re.findall(rb'"function":"([^"]+)"',source)}
 require(targets<=set(fs)|{IMPORT},"Every call resolved")
 require(source.count(('"function":"'+IMPORT+'"').encode())==1,"One native domain-owner import site")
 require(b"native_disk_init_anon_ownership" not in source and b"paging_claim_valid" not in source,"No legacy full-window consumer")
 require(b"x86." not in source and b"buffer.address" not in source,"Ordinary views only")
 require(fs[EXPORT]==old[EXPORT],"Whole old request, prefix, refusal and generation algorithm")
 require(fs["uc_record"]==old["uc_record"],"Whole old record layout and publication arithmetic")
 abi=dict(schema="heptakernel.default-task-domain-usercopy-plan-v1-abi.v1",
  profile="hepta.hia.program.disjoint.v1",source=SOURCE.relative_to(ROOT).as_posix(),
  source_bytes=len(source),source_sha256=sha(source),source_git_blob=blob(source),
  exports={EXPORT:dict(arguments=["readbuf","readbuf","mutbuf"],root_bytes=[64,65600,192],
   result="u64",effects=["read","write","trap"],effect_mask=14,register_words=6),
   BIND:dict(arguments=["readbuf","mutbuf"],root_bytes=[64,65600],
   result="u64",effects=["read","write","trap"],effect_mask=14,register_words=4)},
  import_provider=dict(name=IMPORT,arguments=["readbuf","readbuf"],root_bytes=[16384,4640],
   result="u64",effects=["read","trap"],effect_mask=10,register_words=4,call_sites=1,
   source="src/default_task_domain_owner_v2.hepta"),
  owner_prefix=dict(bytes=65600,admission_prefix_bytes=57344,
   immutable_domain_offset=40960,immutable_domain_bytes=16384,current_owner_offset=4096,
   current_owner_bytes=4640,configuration_magic="HKDVMC01",state_magic="HKDVMS01",
   config_cache_offset=57344,config_cache_bytes=64,
   initial_frame_offset=41088,initial_roles=["code","stack","data0","data1","data2","data3"]),
  config_binding=dict(root=BIND,requires_complete_current_domain_admission=True,
   requires_zero_cache=True,writes=[[57344,57408]],preserves_all_other_context_bytes=True,
   refuses_before_first_write=True,nonzero_provider_status_forwarded_unchanged=True,
   copied_bytes="All 64 bytes of the original bound paging config; no record relabelling",
   serialized_caller_required=True,concurrent_publication_claimed=False),
  planner=dict(request_magic_preserved_from_exact_source=True,request_version=1,
   count_min=0,count_max=4096,request_bytes=64,owner_bytes=65600,plan_bytes=192,
   plan_magic_ascii="HKDCP001",plan_magic_u64_decimal=str(PLAN_MAGIC),plan_version=1,
   generation_offset=272,active_bank_offset=280,
   zero_count_still_checks_complete_owners=True,zero_count_ignores_address_after_admission=True,
   maximum_segments=2,segment_bytes=64,segment_start=64,prefix_offset=40,
   owner_kind_initial_domain=0,owner_kind_anonymous=1,expected_pte_ad_mask=96,
   rejection_preserves_complete_plan=True,all_readonly_roots_preserved=True,
   initial_window=[1073741824,1073774592],anonymous_window=[1075838976,1076101120]),
  derivation=dict(pinned_inputs=pinned,whole_function_inventory=28,
   complete_vm_dependency_closure=list(retained),unchanged_vm_function_count=19,
   unchanged_vm_functions={n:dict(bytes=len(vm[n]),sha256=sha(vm[n]),complete_byte_equal=True) for n in retained},
   planner_functions=proof,new_functions=["uc_owners",BIND]),
  obligations=[
   "Caller runs original domain VM-state initialization on genuine admitted domain/owner/paging outputs before binding.",
   "The native bind export produces the config cache, stable with the protected current context.",
   "Numeric physical bases are bound to actual correctly reserved allocations and current-task identity.",
   "Only a separately qualified domain-aware terminal consumes HKDCP001 plans.",
   "The privileged terminal binds actual CR3, mappings and immediate pre-copy revalidation before user access.",
   "Complete domain metadata and unique physical ownership remain immutable or serialized across planning and copying."],
  qualification=dict(source_relation_only=True,execution_evidence="Separate immutable native build and host/guest receipts",
    physical_access_qualified=False,default_runtime_adopted=False,full_linux_acceptance="HOLD"))
 return source,(json.dumps(abi,sort_keys=True,indent=2)+"\n").encode(),abi
def check():
 source,abi_raw,abi=generate()
 require(SOURCE.read_bytes()==source,"Generated HIA differs")
 require(ABI.read_bytes()==abi_raw,"Generated ABI differs")
 return abi
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true");a=p.parse_args()
 if a.check:value=check()
 else:
  source,abi_raw,value=generate()
  SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
  SOURCE.write_bytes(source);ABI.write_bytes(abi_raw)
 print(json.dumps(dict(status="PASS",source=value["source"],source_bytes=value["source_bytes"],
  source_sha256=value["source_sha256"],functions=28,retained_vm_functions=19,
  actual_hia_compiler_processes=0,native_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
