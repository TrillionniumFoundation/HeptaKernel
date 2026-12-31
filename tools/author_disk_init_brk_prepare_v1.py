#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author/check ordinary brk admission-before-planning. No target execution."""
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE="src/disk_init_brk_prepare_v1.hepta"
ABI="compatibility/disk-init-brk-prepare-v1-abi.json"
EXPORT="native_disk_init_brk_prepare_v1"
MAGIC=3544422320481323336
PINS={
"src/disk_init_brk_plan.hepta":"009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29",
"src/disk_init_brk_data_rlimit_admission_v1.hepta":"f85c8c44da43e41945c082d056f97389c3d21b731ab11e61c36216cf9a5a6c6d",
"src/linux_data_rlimit.hepta":"e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8"}
PREFIX="""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_disk_init_brk_prepare_v1)
import native_disk_init_brk_data_rlimit_admit_v1(readbuf,readbuf,u64) -> (u64) effects(read,trap)
import native_disk_init_brk_plan(readbuf,mutbuf,u64) -> (u64) effects(read,write,trap)
fn native_disk_init_brk_prepare_v1(request:readbuf,state:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(request:readbuf,state:readbuf,output:mutbuf)
  request_length:usize = buffer.len(request)
  state_length:usize = buffer.len(state)
  output_length:usize = buffer.len(output)
  request_bytes:usize = const() {"value":168}
  state_bytes:usize = const() {"value":64}
  output_bytes:usize = const() {"value":160}
  request_shape:bool = compare.eq(request_length,request_bytes)
  state_shape:bool = compare.eq(state_length,state_bytes)
  output_shape:bool = compare.eq(output_length,output_bytes)
  first_shapes:bool = bool.and(request_shape,state_shape)
  all_shapes:bool = bool.and(first_shapes,output_shape)
  branch all_shapes admission(request,state,output) input_error()
block admission(admission_request:readbuf,admission_state:readbuf,admission_output:mutbuf)
  requested_at:usize = const() {"value":160}
  requested_value:u64 = call(admission_request,requested_at) {"function":"brk_prepare_read_u64"}
  capture_at:usize = const() {"value":0}
  capture_bytes:usize = const() {"value":160}
  capture_view:readbuf = borrow.read_range(admission_request,capture_at,capture_bytes)
  admission_status:u64 = call(admission_state,capture_view,requested_value) {"function":"native_disk_init_brk_data_rlimit_admit_v1"}
  _ = loan.end(capture_view)
  allowed_status:u64 = const() {"value":0}
  allowed:bool = compare.eq(admission_status,allowed_status)
  branch allowed plan(admission_state,admission_output,requested_value) refusal(admission_state,admission_output,requested_value,admission_status)
block refusal(refusal_state:readbuf,refusal_output:mutbuf,refusal_requested:u64,refusal_status:u64)
  minimum_status:u64 = const() {"value":1}
  data_status:u64 = const() {"value":2}
  is_minimum:bool = compare.eq(refusal_status,minimum_status)
  is_data:bool = compare.eq(refusal_status,data_status)
  ordinary_refusal:bool = bool.or(is_minimum,is_data)
  branch ordinary_refusal complete_refusal(refusal_state,refusal_output,refusal_requested,refusal_status) private_error(refusal_status)
block complete_refusal(complete_state:readbuf,complete_output:mutbuf,complete_requested:u64,complete_disposition:u64)
  complete_status:u64 = call(complete_state,complete_output,complete_requested,complete_disposition) {"function":"brk_prepare_write_header"}
  ret(complete_status)
block plan(plan_state:readbuf,plan_output:mutbuf,plan_requested:u64)
  plan_at:usize = const() {"value":32}
  plan_bytes:usize = const() {"value":128}
  plan_view:mutbuf = borrow.mut_range(plan_output,plan_at,plan_bytes)
  planner_status:u64 = call(plan_state,plan_view,plan_requested) {"function":"native_disk_init_brk_plan"}
  _ = loan.end(plan_view)
  planner_success:u64 = const() {"value":0}
  planner_ok:bool = compare.eq(planner_status,planner_success)
  branch planner_ok ready(plan_state,plan_output,plan_requested) private_error(planner_status)
block ready(ready_state:readbuf,ready_output:mutbuf,ready_requested:u64)
  ready_disposition:u64 = const() {"value":0}
  ready_status:u64 = call(ready_state,ready_output,ready_requested,ready_disposition) {"function":"brk_prepare_write_header"}
  ret(ready_status)
block private_error(error_status:u64)
  ret(error_status)
block input_error()
  shape_status:u64 = const() {"value":18446744073709551594}
  ret(shape_status)
end
fn brk_prepare_write_header(state:readbuf,output:mutbuf,requested:u64,disposition:u64) -> (u64) effects(read,write,trap) entry(start)
block start(state:readbuf,output:mutbuf,requested:u64,disposition:u64)
  old_break_at:usize = const() {"value":32}
  old_break:u64 = call(state,old_break_at) {"function":"brk_prepare_read_u64"}
  disposition_at:usize = const() {"value":8}
  header_old_break_at:usize = const() {"value":16}
  header_requested_at:usize = const() {"value":24}
  header_magic_at:usize = const() {"value":0}
  header_magic:u64 = const() {"value":3544422320481323336}
  disposition_store:u32 = call(output,disposition_at,disposition) {"function":"brk_prepare_write_u64"}
  old_break_store:u32 = call(output,header_old_break_at,old_break) {"function":"brk_prepare_write_u64"}
  requested_store:u32 = call(output,header_requested_at,requested) {"function":"brk_prepare_write_u64"}
  magic_store:u32 = call(output,header_magic_at,header_magic) {"function":"brk_prepare_write_u64"}
  success:u64 = const() {"value":0}
  ret(success)
end
"""
def sha(raw): return hashlib.sha256(raw).hexdigest()
def generated(root):
    for p,digest in PINS.items():
        if sha((root/p).read_bytes())!=digest: raise ValueError("provider identity differs: "+p)
    original=(root/"src/disk_init_brk_plan.hepta").read_text()
    helpers=[]
    for old,new in (("brk_read_word","brk_prepare_read_u64"),("brk_write_word","brk_prepare_write_u64")):
        rows=re.findall(r"(?ms)^fn "+old+r"\([^\n]*\n.*?^end\n",original)
        if len(rows)!=1: raise ValueError("complete provider helper missing: "+old)
        helpers.append(rows[0].replace(old,new))
    raw=(PREFIX+"".join(helpers)).encode()
    abi={
      "schema":"heptakernel.disk-init-brk-prepare-v1.abi.v1",
      "source":SOURCE,"source_sha256":sha(raw),"profile":"hepta.hia.program.disjoint.v1",
      "export":EXPORT,"parameters":["readbuf","readbuf","mutbuf"],
      "parameter_codes":[6,6,7],"result":"u64","effect_bits":14,"machine_argument_words":6,
      "exact_root_bytes":[168,64,160],
      "request":{"capture":[0,160],"requested_u64":160,
        "capture_abi":"compatibility/native-disk-init-brk-data-rlimit-admission-v1-abi.json"},
      "state_abi":"compatibility/disk-init-brk-plan-abi.json",
      "output":{"magic":MAGIC,"magic_bytes":"HIABRQ01",
        "fields":{"magic":0,"disposition":8,"old_break":16,"requested":24},"plan":[32,128],
        "dispositions":{"PLAN_READY":0,"MINIMUM_REFUSED":1,"DATA_LIMIT_REFUSED":2},
        "refusal_plan_bytes_preserved":True,"private_error_all_bytes_preserved":True,
        "old_break_is_not_planned_target":True,"header_magic_written_last":True},
      "returns":{"prepared_result":0,"shape_error_u64":18446744073709551594,
        "private_errors":"Admission/planner private errors propagate at full u64 width with unchanged output under the unchanged provider contract."},
      "decision_order":["All exact full-width shapes before payload access.",
        "Unchanged admission before any planner call or output store.",
        "Admission1/2 publishes only the old-break refusal header; plan128 is preserved.",
        "Admission0 invokes the unchanged planner into output32..160.",
        "Planner success publishes PLAN_READY header containing old break, not future target."],
      "closed_graph":{"objects":4,"exports":5,"abi_records":8,"rel32_calls":3,
        "call_edges":{EXPORT:["native_disk_init_brk_data_rlimit_admit_v1","native_disk_init_brk_plan"],
          "native_disk_init_brk_data_rlimit_admit_v1":["native_linux_check_data_rlimit"],
          "native_disk_init_brk_plan":[],"native_disk_init_brk_finish":[],"native_linux_check_data_rlimit":[]}},
      "unchanged_providers":PINS,
      "caller_contract":[
        "Complete roots are resident and stable; output is disjoint from readonly roots and active frames. Readonly input roots may alias under the original admission contract.",
        "The caller owns actual task/current association, coherent RLIMIT and capture lifetimes, and old heap state under one exclusive protocol.",
        "Private errors are not Linux brk errno. Admission1/2 yields old_break without planner, finish or backend.",
        "PLAN_READY requires original plan-decision inspection. A refused plan returns old_break; admitted changes still require a matching real backend and finish.",
        "The header records old break. Preparing a target does not commit mappings or the break.",
        "Magic-last sequential stores do not provide hardware atomic publication, concurrent visibility or fault rollback."],
      "scope":{"ordinary_prepare_only":True,"state_mutation":False,"backend_calls":0,"finish_calls":0,
        "syscall12_installed":False,"default_runtime_adopted":False,"runtime_stack_qualified":False,
        "full_linux_acceptance":"HOLD"}}
    return raw,(json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--root",type=Path,default=ROOT)
    group=p.add_mutually_exclusive_group();group.add_argument("--write",action="store_true");group.add_argument("--check",action="store_true")
    a=p.parse_args();root=a.root.resolve();raw,abi=generated(root)
    for name,data in ((SOURCE,raw),(ABI,abi)):
        path=root/name
        if a.write:path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
        elif path.read_bytes()!=data:raise SystemExit("generated content differs: "+name)
    print(json.dumps({"status":"SOURCE_CHECK_PASS","source_sha256":sha(raw),"abi_sha256":sha(abi),
      "provider_files_changed":False,"native_execution":False},sort_keys=True))
if __name__=="__main__":main()
