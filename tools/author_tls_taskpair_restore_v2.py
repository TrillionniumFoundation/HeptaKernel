#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author v2 restore ordering around the unchanged typed x86 TLS terminals."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_tls_taskpair_transfer_v2 as transfer
import author_disk_init_tls_set as original
SOURCE=ROOT/"src/tls_taskpair_restore_v2.hepta"
ABI=ROOT/"compatibility/tls-taskpair-restore-v2-abi.json"
EXPORT="native_tls_taskpair_restore_v2"
IMPORTS={transfer.EXPORTS[i]:([6,6,7],1,14,1) for i in (2,3,4,5)}
IMPORTS.update(native_x86_tls_snapshot=([7],1,28,1),native_x86_tls_set_commit=([6,7,3,1],1,62,2))
sha=lambda raw:hashlib.sha256(raw).hexdigest()
class Text(transfer.Text):
 def read(self,root,at):return self.call("u64","tr_read",root,self.c(at,"usize") if isinstance(at,int) else at)
 def write(self,root,at,value):return self.call("u32","tr_write",root,self.c(at,"usize") if isinstance(at,int) else at,value)
def stage(t,label,target,next_label):
 t.line("block "+label+"(o:readbuf,i:readbuf,s:mutbuf)")
 result=t.call("u64",target,"o","i","s")
 t.line("  branch "+t.eq(result,0)+" "+next_label+"(o,i,s) refused("+result+")")
def compose():
 raw_old,spec_old=original.compose();assert original.SOURCE.read_bytes()==raw_old
 raw_transfer,spec_transfer=transfer.compose();assert transfer.SOURCE.read_bytes()==raw_transfer
 t=Text();t.line("hia-asm.v1 hepta.hia.program.tlscall.v1 selfhost_elf");t.line("exports("+EXPORT+")")
 types={1:"u64",3:"u32",6:"readbuf",7:"mutbuf"}
 for name,(parameters,_,effects,_) in IMPORTS.items():
  declaration=[effect for bit,effect in ((16,"privilege"),(32,"atomic"),(2,"read"),(4,"write"),(8,"trap")) if effects&bit]
  t.line("import "+name+"("+",".join(types[p] for p in parameters)+") -> (u64) effects("+",".join(declaration)+")")
 t.fn(EXPORT,"outgoing:readbuf,incoming:readbuf,state:mutbuf",effects="privilege,atomic,read,write,trap")
 t.shape((("outgoing",1280),("incoming",1280),("state",3584)),"prepare(outgoing,incoming,state)")
 stage(t,"prepare",transfer.EXPORTS[2],"snapshot")
 t.line("block snapshot(o:readbuf,i:readbuf,s:mutbuf)")
 view=t.slice("s",672,32,True);returned=t.call("u64","native_x86_tls_snapshot",view);t.end(view)
 t.write("s",96,returned);t.line("  jump snapshot_ready(o,i,s)")
 stage(t,"snapshot_ready",transfer.EXPORTS[3],"fs")
 for gs in (False,True):
  name="gs" if gs else "fs"
  t.line("block "+name+"(o:readbuf,i:readbuf,s:mutbuf)")
  returned=t.call("u64","tr_"+name,"s");t.write("s",88 if gs else 80,returned)
  t.line("  jump "+name+"_finish(o,i,s)")
  if gs:
   t.line("block gs_finish(o:readbuf,i:readbuf,s:mutbuf)")
   t.ret(t.call("u64",transfer.EXPORTS[5],"o","i","s"))
  else:stage(t,"fs_finish",transfer.EXPORTS[4],"gs")
 t.line("block refused(status:u64)");t.ret("status")
 t.result("invalid",-22);t.line("end")
 for gs in (False,True):
  t.fn("tr_"+("gs" if gs else "fs"),"state:mutbuf",effects="privilege,atomic,read,write,trap")
  view=t.whole("state");desired=t.read(view,2304+(344 if gs else 336));t.end(view)
  expected=t.slice("state",384,32);receipt=t.slice("state",544 if gs else 416,128,True)
  status=t.call("u64","native_x86_tls_set_commit",expected,receipt,t.c(4097 if gs else 4098,"u32"),desired)
  t.end(receipt,expected);t.ret(status);t.line("end")
 functions={name.decode():body for body,name in re.findall(rb"(?ms)^(fn ([A-Za-z0-9_]+)\(.*?^end\n)",raw_old)}
 raw=t.bytes();helpers={}
 for before,after in (("ts_read","tr_read"),("ts_write","tr_write")):
  body=functions[before];renamed=re.sub(rb"\b"+before.encode()+rb"\b",after.encode(),body)
  raw+=renamed;helpers[after]=dict(original_function=before,original_sha256=sha(body),renamed_sha256=sha(renamed))
 assert not any(token in raw for token in (b"x86.",b"buffer.address",b"borrow.address",b"mmio."))
 spec=dict(schema="heptakernel.tls-taskpair-restore-v2-abi.v1",version=2,source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),
  profile="hepta.hia.program.tlscall.v1",metadata_contract=9,export=dict(name=EXPORT,parameters=[6,6,7],result=1,effects=62),
  imports={name:dict(parameters=params,result=result,effects=effects,call_sites=calls) for name,(params,result,effects,calls) in IMPORTS.items()},
  root_bytes=dict(outgoing=1280,incoming=1280,state=3584),
  graph=dict(objects=4,abi_records=16,external_calls=7,native_object_capacity=24,native_abi_record_capacity=1024),
  ordering=["freeze_both_settled_owners","original_snapshot","bind_full_snapshot_return","ordinary_snapshot_gate",
    "original_SET_FS","bind_full_FS_return","ordinary_full_FS_receipt_gate","original_SET_GS","bind_full_GS_return",
    "ordinary_full_GS_receipt_gate","await_external_destination_CR3_and_activation_witness"],
  providers={name:dict(path="src/"+name+".hepta",sha256=sha((ROOT/"src"/(name+".hepta")).read_bytes())) for name in ("x86_tls_snapshot","x86_tls_set_commit")},
  transfer=dict(path=str(transfer.SOURCE.relative_to(ROOT)),sha256=sha(raw_transfer)),retained_helpers=helpers,
  rules=dict(per_task_roots_readonly=True,whole_current_u64_return_bound=True,original_receipts_readonly_to_ordinary_gates=True,
    no_instruction_bytes_authored_by_python=True,no_CR3_instruction=True,no_user_return=True,
    successful_result_leaves_phase_6=True,all_failed_or_pending_reentry_refused=True,no_retry_or_rollback=True),
  scope=dict(single_cpu_cooperative_retained_pair=True,protected_configuration_required=True,
    nmi_and_nested_entry_exclusion_required=True,ordinary_state_does_not_authenticate_task_origin=True,
    paired_writes_are_not_atomic=True,hardware_restore_qualified=False,default_runtime_connected=False,
    runtime_qualified=False,full_linux_acceptance="HOLD"))
 return raw,spec
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--check",action="store_true");a=p.parse_args();raw,spec=compose()
 outputs={SOURCE:raw,ABI:(json.dumps(spec,indent=2,sort_keys=True)+"\n").encode()}
 for path,data in outputs.items():
  if a.check:assert path.read_bytes()==data
  else:assert not path.exists();path.write_bytes(data)
 print(json.dumps(dict(status="CHECKED" if a.check else "AUTHORED",files={str(p.relative_to(ROOT)):dict(bytes=len(data),sha256=sha(data)) for p,data in outputs.items()},host_subject_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
