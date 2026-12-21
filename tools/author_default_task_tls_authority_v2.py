#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a separate TLS-aware default-frame authority with a gated return."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import default_task_authority_build_support as original
import author_tls_taskpair_transfer_v2 as transfer
SOURCE=ROOT/"src/default_task_tls_authority_v2.hepta"
ABI=ROOT/"compatibility/default-task-tls-authority-v2-abi.json"
EXPORTS=tuple(name+"_tls_v2" for name in original.CALLER_EXPORTS)
MAGIC=int.from_bytes(b"DTATLS02","little")
OLD_MAGIC=3544415727690990664
WITNESS=1520
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def functions(raw):
 pairs=re.findall(rb"(?ms)^(fn ([A-Za-z0-9_]+)\(.*?^end\n)",raw)
 result={name.decode():body for body,name in pairs};assert len(result)==len(pairs);return result
def once(raw,old,new):
 assert raw.count(old)==1,(old,raw.count(old));return raw.replace(old,new)
class Text(transfer.Text):
 def read(self,root,at):return self.call("u64","dtx_read",root,self.c(at,"usize") if isinstance(at,int) else at)
 def mutread(self,root,at):return self.call("u64","dt_mut_read",root,self.c(at,"usize") if isinstance(at,int) else at)
 def write(self,root,at,value):return self.call("u32","dt_write",root,self.c(at,"usize") if isinstance(at,int) else at,value)
def config_match(t):
 t.fn("dtx_config_matches","config:readbuf,authority:mutbuf",result="bool")
 checks=[t.call("bool","dtx_config_valid","config")]
 for left,right in ((16,80),(24,88),(40,96),(48,104),(64,112),(72,120),
                    (80,1304),(88,1320),(96,1336),(104,1352),(112,1368)):
  checks.append(t.same(t.read("config",left),t.mutread("authority",right)))
 t.ret(t.all(*checks));t.line("end")
def owner_valid(t):
 t.fn("dtx_owner_valid","hardware:readbuf,authority:mutbuf",result="bool")
 cfg=t.slice("hardware",1392,128);good=t.call("bool","dtx_config_matches",cfg,"authority")
 slot=t.mutread("authority",24)
 epoch=t.op("u64","select",t.eq(slot,0),t.read(cfg,32),t.read(cfg,56));t.end(cfg)
 binding=t.slice("hardware",112,64);owned=t.slice("hardware",384,320)
 status=t.call("u64","dtx_identity",binding,owned);t.end(owned,binding)
 work=t.slice("hardware",112,1280);tail=t.call("u64","dtx_tail_check",work);t.end(work)
 task=t.op("u64","select",t.eq(slot,0),t.mutread("authority",192),t.mutread("authority",256))
 incarnation=t.op("u64","select",t.eq(slot,0),t.mutread("authority",200),t.mutread("authority",264))
 phase,gen=t.read("hardware",392),t.read("hardware",432)
 checks=[good,t.eq(status,0),t.eq(tail,0),t.same(t.read("hardware",120),task),
  t.same(t.read("hardware",128),incarnation),t.eq(t.read("hardware",136),0),
  t.same(t.read("hardware",144),epoch),t.same(t.read("hardware",160),t.mutread("authority",1304)),
  t.either(t.all(t.eq(phase,0),t.eq(gen,0)),t.all(t.eq(phase,2),t.cmp("gt",gen,0))),
  t.eq(t.read("hardware",688),0)]
 for cache,observed in ((336,64),(344,56),(352,96),(360,104)):
  checks.append(t.same(t.read("hardware",112+cache),t.read("hardware",observed)))
 for at in (336,344):checks.append(t.cmp("lt",t.read("hardware",112+at),transfer.LIMIT))
 for at in (352,360):checks.append(t.eq(t.read("hardware",112+at),0))
 t.ret(t.all(*checks));t.line("end")
def hardware(t):
 t.fn("dt_hardware_valid","raw:readbuf,hardware:readbuf,authority:mutbuf",result="bool")
 slot=t.mutread("authority",24);parent=t.eq(slot,0)
 root=t.op("u64","select",parent,t.mutread("authority",240),t.mutread("authority",304))
 top=t.op("u64","select",parent,t.mutread("authority",128),t.mutread("authority",136))
 syscall=t.mutread("authority",1320)
 checks=[t.eq(t.read("hardware",0),1),t.eq(t.read("hardware",8),1),
  t.same(t.read("hardware",16),root),t.same(t.read("hardware",24),t.mutread("authority",1336)),
  t.same(t.read("hardware",32),t.mutread("authority",1352)),t.eq(t.read("hardware",40),32),
  t.same(t.read("hardware",48),t.mutread("authority",1304)),
  t.same(t.read("hardware",72),t.op("u64","int.sub.wrap",syscall,t.c(160))),
  t.same(t.read("hardware",80),t.op("u64","int.sub.wrap",syscall,t.c(224))),
  t.eq(t.read("hardware",96),0),t.eq(t.read("hardware",104),0)]
 flags=t.read("hardware",88)
 checks.extend((t.eq(t.op("u64","bit.and",flags,t.c(1536)),0),
  t.eq(t.op("u64","bit.and",flags,t.c(2)),2),
  t.call("bool","dt_frame_check","raw",top,t.c(True,"bool")),
  t.call("bool","dtx_owner_valid","hardware","authority")))
 t.ret(t.all(*checks));t.line("end")
def selected(t):
 t.fn(EXPORTS[5],"authority:mutbuf,transfer:readbuf",effects="read,trap")
 t.shape((("authority",1408),("transfer",3584)),"authority_check(authority,transfer)")
 t.line("block authority_check(a:mutbuf,x:readbuf)")
 status=t.call("u64","dt_authority_check","a")
 t.line("  branch "+t.eq(status,0)+" transfer_check(a,x) refused("+status+")")
 t.line("block transfer_check(a:mutbuf,x:readbuf)")
 status=t.call("u64","dtx_phase","x",t.c(1))
 t.line("  branch "+t.eq(status,0)+" binding(a,x) not_returnable()")
 t.line("block binding(a:mutbuf,x:readbuf)")
 cfg=t.slice("x",128,128);good=t.call("bool","dtx_config_matches",cfg,"a");t.end(cfg)
 selected=t.mutread("a",24);capture=t.mutread("a",16)
 okay=t.all(good,t.same(selected,t.read("x",32)),t.op("bool","compare.le",t.read("x",64),capture))
 t.line("  branch "+okay+" original_address(a) not_returnable()")
 t.line("block original_address(a:mutbuf)")
 t.ret(t.call("u64","dtls_selected_address","a"))
 t.line("block refused(status:u64)");t.ret("status")
 t.result("not_returnable",-11);t.result("invalid",-22);t.line("end")

def compose():
 baseline=original.source_binding();raw_old=original.SOURCE.read_bytes();old=functions(raw_old)
 assert sha(raw_old)==original.SOURCE_SHA256
 transfer_raw,transfer_spec=transfer.compose();assert transfer.SOURCE.read_bytes()==transfer_raw
 base=dict(old);changes={}
 def edit(name,before,after,label):
  base[name]=once(base[name],before,after);changes.setdefault(name,[]).append(label)
 edit("dt_base_init",b'  v65:u64 = const() {"value":1}',b'  v65:u64 = const() {"value":2}',"authority version store 1 -> 2 only")
 edit("dt_authority_check",b'  v298:u64 = const() {"value":'+str(OLD_MAGIC).encode()+b'}',
  b'  v298:u64 = const() {"value":'+str(MAGIC).encode()+b'}',"authority magic v2")
 edit("dt_authority_check",b'  v300:u64 = const() {"value":1}',b'  v300:u64 = const() {"value":2}',"authority version check 1 -> 2 only")
 edit("native_default_task_init",b'  bindings__magic:u64 = const() {"value":'+str(OLD_MAGIC).encode()+b'}',
  b'  bindings__magic:u64 = const() {"value":'+str(MAGIC).encode()+b'}',"publish separate v2 authority magic")
 edit("native_default_task_capture",b'  start__hw:usize = const() {"value":112}',
  b'  start__hw:usize = const() {"value":1520}',"witness extends actual112 + fullowner1280 + protected-transfer-config128")
 generated=Text();hardware(generated);new_hardware=generated.bytes()
 assert list(functions(new_hardware))==["dt_hardware_valid"]
 base["dt_hardware_valid"]=new_hardware;changes["dt_hardware_valid"]=["full current owner/cache/generation/incarnation/epoch plus actual hardware witness; nonzero FS/GS permitted only on exact match"]
 mapping={name:(name+"_tls_v2" if name in original.CALLER_EXPORTS else "dtls_"+name[3:] if name.startswith("dt_") else name) for name in old}
 mapping["native_default_task_selected_frame"]="dtls_selected_address"
 def rename(raw,mapping=mapping):
  pattern=rb"\b(?:"+b"|".join(re.escape(name.encode()) for name in sorted(mapping,key=lambda x:-len(x)))+rb")\b"
  return re.sub(pattern,lambda match:mapping[match.group().decode()].encode(),raw)
 header=raw_old.split(b"fn ",1)[0]
 header=re.sub(rb"^exports\([^\n]+\)\n",("exports("+",".join(EXPORTS)+")\n").encode(),header,flags=re.M)
 result=header;derivations={}
 for name in old:
  body=rename(base[name]);result+=body
  derivations[name]=dict(renamed=mapping[name],original_sha256=sha(old[name]),
   modified_before_name_replacement_sha256=sha(base[name]),derived_sha256=sha(body),
   source_preserving_rename_only=base[name]==old[name],changes=changes.get(name,[]))
 extra=Text();config_match(extra);owner_valid(extra);selected(extra);result+=rename(extra.bytes())
 helpers=functions(transfer_raw);names=("tp_read","tp_zero","tp_tail_check","tp_binding_valid","tp_identity","tp_config_valid","tp_phase")
 helper_mapping={name:"dtx_"+name[3:] for name in names};retained={}
 for name in names:
  body=rename(helpers[name],helper_mapping);result+=body
  retained[name]=dict(renamed=helper_mapping[name],original_sha256=sha(helpers[name]),derived_sha256=sha(body))
 complete=functions(result)
 assert len(complete)==len(old)+3+len(names) and set(EXPORTS)<=set(complete)
 assert re.findall(rb"^import ([A-Za-z0-9_]+)\(",result,re.M)==[name.encode() for name in original.IMPORTS]
 assert not any(token in result for token in (b"x86.",b"buffer.address",b"borrow.address",b"mmio."))
 spec=dict(schema="heptakernel.default-task-tls-authority-v2-abi.v1",version=2,
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(result),profile="hepta.hia.program.disjoint.v1",
  authority_magic=MAGIC,authority_version=2,config_bytes=256,config_layout_version=1,authority_bytes=1408,
  hardware_witness=dict(bytes=1520,actual_hardware=[0,112],full_current_owner=[112,1280],protected_transfer_config=[1392,128]),
  exports=[dict(name=name,parameters=([7,6] if i==5 else original.RECORDS[i][2]),result=1,effects=10 if i==5 else 14)
           for i,name in enumerate(EXPORTS)],imports=list(original.IMPORTS),
  original=dict(source=str(original.SOURCE.relative_to(ROOT)),source_sha256=sha(raw_old),abi_sha256=sha(original.ABI.read_bytes()),
    full_abi=json.loads(original.ABI.read_bytes())),
  derivations=derivations,retained_transfer_helpers=retained,new_helpers=["dtx_config_matches","dtx_owner_valid",EXPORTS[5]],
  preserved_complete_provider_objects=[dict(role="raw_wait",sha256=original.RAW_OBJECT_SHA256),dict(role="terminal",sha256=original.raw_wait.PROVIDER_OBJECT_SHA256)],
  source_change_boundary=dict(old_zero_tls_source_unchanged=True,old_tests_unchanged=True,
   original_logical_config_preserved=True,wait_exit_and_legacy_function_bodies_only_renamed=True,
   selected_original_function_preserved_as_private=True,selected_export_adds_active_transfer_gate=True),
  scope=dict(ordinary_success_authenticates_origin=False,protected_fixed_roots_required=True,
   witness_copy_must_be_bound_to_actual_current_owner_and_readonly_config=True,
   single_cpu_cooperative_retained_pair=True,only_zero_FS_GS_selectors=True,nonzero_FS_GS_bases=True,
   nmi_nested_or_migration_exclusion_qualified=False,actual_task_switches=0,default_runtime_connected=False,
   runtime_qualified=False,full_linux_acceptance="HOLD"))
 return result,spec
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true");a=p.parse_args()
 raw,spec=compose();outputs={SOURCE:raw,ABI:(json.dumps(spec,indent=2,sort_keys=True)+"\n").encode()}
 for path,data in outputs.items():
  if a.check:assert path.read_bytes()==data
  else:assert not path.exists();path.write_bytes(data)
 print(json.dumps(dict(status="CHECKED" if a.check else "AUTHORED",files={str(p.relative_to(ROOT)):dict(bytes=len(raw),sha256=sha(raw)) for p,raw in outputs.items()},host_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
