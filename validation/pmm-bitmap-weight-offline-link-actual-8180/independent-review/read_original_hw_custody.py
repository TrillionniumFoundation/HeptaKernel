#!/usr/bin/env python3
"""Review original tool/child receipts after the first hw link; no execution."""
from pathlib import Path
import json,hashlib,stat
T=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-01")
P=Path("/workspace/scratch/8180d1087e74/pmm-weight-offline-link-source-01")
R=Path("/tmp/heptakernel-8180-pmm-weight-offline-independent-results-01")
C=Path("/tmp/heptakernel-8180-pmm-weight-offline-link-actual-01")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
terminal_bytes=(C/"original-link-execution.json").read_bytes()
assert ident(terminal_bytes)["git_blob"]=="d7e46535923f1e4af7ff81b5695e67a71b6feb2b"
terminal=json.loads(terminal_bytes)
raw=(T/"output/report.json").read_bytes()
assert ident(raw)["git_blob"]=="7d509933e64169a45f60fa19fb4ec0a31c74347c"
report=json.loads(raw)
cfg=json.loads((T/"source/config.json").read_bytes())
assert terminal["initial_tool_response"]["session_id"]==39883
assert terminal["initial_tool_response"]["chunk_id"]=="fde215"
assert terminal["terminal_tool_response"]["chunk_id"]=="e001b8"
assert terminal["terminal_tool_response"]["exit_code"]==1
assert terminal["observed_terminal_exit"]==1 and terminal["observed_observer_status"]=="FAIL"
assert terminal["observed_original_linker_calls"]==1 and terminal["observed_first_linker_exit"]==0
assert terminal["remaining_four_linker_calls_started"] is False and terminal["automatic_retries"]==0
assert terminal["request"]["git_blob"]=="4926e3c7f023027d47e5b0ecfe28ee8a69351827"
assert terminal["source"]==ident((T/"source/observe.py").read_bytes())==report["source"]
assert terminal["launch"]["dispatched"] is True and terminal["launch"]["cwd"]==str(T)
assert terminal["launch"]["request"]==terminal["request"]
stdout=(P/"data/original-link-observer.stdout").read_bytes()
stderr=(P/"data/original-link-observer.stderr").read_bytes()
assert json.loads(stdout)=={"status":"FAIL","linker_calls":1,"report":ident(raw)} and stderr==b""
original_failed_receipt=P/"data/original-link-execution.json"
assert original_failed_receipt.exists() and original_failed_receipt.stat().st_size==0
assert terminal["original_receipt_write_failure"]["observed_file_bytes"]==0
ownership=report["child_ownership"]
assert ownership["subreaper_enabled"] is True and ownership["previous_subreaper"]==0 and ownership["initial_children"]==[]
assert ownership["owner_pid"]==report["final_child_closure"]["owner_pid"]==report["commands"][0]["ownership_closure"]["owner_pid"]
for receipt in (report["final_child_closure"],report["commands"][0]["ownership_closure"]):
 assert receipt["closed"] is True and receipt["signals"]==receipt["reaped"]==[]
expected=set(cfg["files"])|{"source/observe.py","source/config.json","preparation-report.json","output/report.json"}
expected|={"output/commands/hw/"+n for n in ("start.json","launched.json","result.json","stdout","stderr")}
expected|={"work/"+cfg["commands"][0][n] for n in ("target","map")}
inventory={}
for path in T.rglob("*"):
 assert not path.is_symlink()
 if path.is_file():
  st=path.stat()
  assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=64*1024*1024
  inventory[str(path.relative_to(T))]={"mode":stat.S_IMODE(st.st_mode),**ident(path.read_bytes())}
assert set(inventory)==expected and len(inventory)==66
prep=json.loads((T/"preparation-report.json").read_bytes())
assert prep["status"]=="PREPARED_DATA_ONLY" and prep["compiler_calls"]==prep["linker_calls"]==prep["guest_calls"]==0
assert prep["observer"]==terminal["source"]
result={"schema":"heptakernel.pmm-original-hw-terminal-custody-independent-review.v1",
 "status":"ORIGINAL_FAILURE_AND_TERMINAL_RECEIPTS_MATCH",
 "original_terminal":ident(terminal_bytes),"original_report":ident(raw),
 "original_outer_stdout":ident(stdout),"original_outer_stderr":ident(stderr),
 "original_tool_session":39883,"original_terminal_chunk":"e001b8","original_terminal_exit":1,
 "observer_status":"FAIL","original_linker_calls":1,"original_ld_exit":0,
 "remaining_variants_started":False,"original_recorded_retries":0,
 "actual_task_files":66,"whole_actual_task_inventory":inventory,
 "ownership":ownership,"first_command_closure":report["commands"][0]["ownership_closure"],
 "final_closure":report["final_child_closure"],
 "ENOSPC_original_receipt_retained_zero_bytes":True,
 "complete_terminal_recovered_under_separate_tmp_root":True,
 "scope":"Data-only consistency review of original receipts and all original task bytes; no new subject started and no prior failure reclassified.",
 "subject_calls":0,"ref_moves":0}
out=R/"original-hw-terminal-custody-review.json"
assert not out.exists()
out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print(json.dumps({"status":result["status"],"result":ident(out.read_bytes()),"task_files":66,"subject_calls":0},sort_keys=True))
