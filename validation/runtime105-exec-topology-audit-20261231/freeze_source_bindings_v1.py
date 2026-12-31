#!/usr/bin/env python3
"""Freeze audited source bytes and their original105 source-input relationships."""
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

BASE = Path("/home/qq/HeptaKernel-work-532aafcf-20261231")
ROOT = BASE / "runtime105-exec-topology-static-fac9f1c8"
SOURCE = ROOT / "source"
COMMIT = "fac9f1c804f512cbd730db80079c09aaa6e4ca56"
REPORT = BASE / "runtime105-resource-bindings-52919358826-v2/selected-originals/entry/runtime105/report.json"
REPORT_SHA = "f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47"
PATHS = [
 "arch/x86_64/disk_init_callback_dispatch_boot.S",
 "arch/x86_64/disk_init_user_entry_boot_v1.S",
 "arch/x86_64/vfs_guest_exec_return.inc.S",
 "src/disk_init_user_paging.hepta",
 "src/disk_init_user_memory_claim.hepta",
 "src/disk_init_vm_frame.hepta",
 "src/disk_init_anon_ownership.hepta",
 "src/disk_init_arena_anon_publish.hepta",
 "src/disk_init_arena_anon_zero.hepta",
 "src/disk_init_arena_pmm.hepta",
 "src/disk_init_usercopy_frame.hepta",
 "src/disk_init_usercopy_plan.hepta",
 "src/disk_init_usercopy_transfer.hepta",
 "src/disk_init_callback_dispatch.hepta",
 "src/x86_linux_vfs_dispatch.hepta",
 "src/x86_native_syscall_dispatch.hepta",
 "src/x86_cr3_switch.hepta",
 "src/disk_init_loader_alias_retire.hepta",
 "src/disk_init_paging_activate.hepta",
 "src/disk_init_brk_init.hepta",
 "src/disk_init_brk_plan.hepta",
 "src/disk_init_brk_publish.hepta",
 "src/vfs_exec_image.hepta",
 "src/disk_init_exec_joint_frames_v1.hepta",
 "src/disk_init_exec_shadow_tables_v1.hepta",
 "src/disk_init_exec_commit_frame_v1.hepta",
 "src/disk_init_exec_commit_prepare_v1.hepta",
 "tools/author_disk_init_exec_joint_frames_v1.py",
 "tools/author_disk_init_exec_shadow_tables_v1.py",
 "tools/author_disk_init_exec_commit_prepare_v1.py",
 "tools/check_disk_init_exec_live_route_source_v1.py",
 "compatibility/disk-init-exec-joint-frames-v1-abi.json",
 "compatibility/disk-init-exec-shadow-tables-v1-abi.json",
 "compatibility/disk-init-exec-commit-prepare-v1-abi.json",
 "compatibility/disk-init-anon-coordinator-abi.json",
 "compatibility/disk-init-anon-ownership-abi.json",
 "compatibility/disk-init-arena-anon-privileged-abi.json",
 "compatibility/disk-init-usercopy-plan-abi.json",
 "compatibility/disk-init-usercopy-transfer-abi.json",
 "compatibility/disk-init-usercopy-frame-abi.json",
 "compatibility/disk-init-brk-init-abi.json",
 "compatibility/disk-init-brk-plan-abi.json",
 "compatibility/disk-init-brk-publish-abi.json",
]
FUNCTIONS = {
 "src/disk_init_user_paging.hepta":["paging_expected","paging_publish"],
 "src/disk_init_vm_frame.hepta":["ac_config","ac_release","ac_commit"],
 "src/disk_init_usercopy_plan.hepta":["uc_owners","uc_page","ac_config","paging_claim_valid"],
 "src/disk_init_brk_publish.hepta":["bp_header","bp_tables","bp_publish","av_mode","ap_parents"],
 "src/vfs_exec_image.hepta":["exec_publish","exec_paging_mode","exec_tables","exec_hardware_geometry"],
}
def sha(data): return hashlib.sha256(data).hexdigest()
def blob(data): return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def save_json(path,obj): path.write_text(json.dumps(obj,sort_keys=True,indent=2)+"\n")
def main():
 out=ROOT/"source-bindings-v1"
 out.mkdir(exist_ok=False)
 buildraw=REPORT.read_bytes()
 assert sha(buildraw)==REPORT_SHA
 build=json.loads(buildraw)
 assert subprocess.check_output(["git","-C",str(SOURCE),"rev-parse","HEAD"],text=True).strip()==COMMIT
 rows=subprocess.check_output(["git","-C",str(SOURCE),"ls-tree","-r",COMMIT,"--",*PATHS],text=True)
 tree={}
 for line in rows.splitlines():
  pre,path=line.split("\t");mode,kind,oid=pre.split();assert kind=="blob";tree[path]=(mode,oid)
 assert set(tree)==set(PATHS), sorted(set(PATHS)-set(tree))
 files=[];functions=[]
 for rel in PATHS:
  raw=(SOURCE/rel).read_bytes();mode,oid=tree[rel]
  assert blob(raw)==oid
  target=out/"sources"/COMMIT/rel
  target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
  original=build["source_inputs"].get(rel)
  record={"path":rel,"source_commit":COMMIT,"bytes":len(raw),"sha256":sha(raw),"git_blob":oid,"git_mode":mode,
          "original105_source_input":original,"original105_source_input_exact_match":None if original is None else (len(raw)==original["bytes"] and sha(raw)==original["sha256"])}
  files.append(record)
  text=raw.decode("utf-8")
  for name in FUNCTIONS.get(rel,[]):
   m=re.search(r"^fn "+re.escape(name)+r"\(.*?^end\n",text,re.M|re.S)
   assert m is not None,(rel,name)
   body=m.group(0).encode()
   functions.append({"path":rel,"function":name,"first_line":text[:m.start()].count("\n")+1,
                     "last_line":text[:m.end()].count("\n"),"bytes":len(body),"sha256":sha(body),"text":m.group(0)})
 additional=json.loads((ROOT/"additional-source-snapshots.json").read_bytes())
 for f in additional["files"]:
  raw=f["content"].encode("utf-8");assert blob(raw)==f["git_blob"]
  target=out/"sources"/additional["source_commit"]/f["path"]
  target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
  files.append({"path":f["path"],"source_commit":additional["source_commit"],"bytes":len(raw),"sha256":sha(raw),"git_blob":f["git_blob"],"original105_source_input":None,"original105_source_input_exact_match":None})
 binds=[f for f in files if f["path"]=="src/disk_init_exec_joint_bind_v1.hepta"]
 assert len(binds)==1 and binds[0]["sha256"]=="0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f"
 ac=[f for f in functions if f["function"]=="ac_config"]
 assert len(ac)==2 and ac[0]["text"]==ac[1]["text"]
 selected_core=["arch/x86_64/disk_init_callback_dispatch_boot.S","src/disk_init_vm_frame.hepta","src/disk_init_usercopy_plan.hepta","src/disk_init_usercopy_transfer.hepta","src/disk_init_anon_ownership.hepta"]
 assert all(next(f for f in files if f["path"]==p)["original105_source_input_exact_match"] is True for p in selected_core)
 source_only=[f["path"] for f in files if f["original105_source_input"] is None]
 changed=[f["path"] for f in files if f["original105_source_input_exact_match"] is False]
 save_json(out/"file-identities.json",files)
 save_json(out/"function-excerpts.json",functions)
 summary={"schema":"heptakernel.runtime105-exec-topology-source-bindings.v1","status":"SOURCE_BYTES_BOUND",
          "original_report_sha256":REPORT_SHA,"source_commits":[COMMIT,additional["source_commit"]],
          "files":len(files),"original105_input_exact_matches":sum(f["original105_source_input_exact_match"] is True for f in files),
          "original105_input_mismatches":changed,"source_paths_absent_from_original105_inputs":source_only,
          "complete_function_excerpts":len(functions),"vm_and_usercopy_ac_config_identical":True,
          "ac_config_sha256":ac[0]["sha256"],"new_native_subject_calls":0,"new_guest_executions":0,
          "source_bytes_in_input_closure_do_not_imply_linked_or_executed":True,"new_exec_runtime_qualified":False}
 save_json(out/"summary.json",summary)
 print(json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()
