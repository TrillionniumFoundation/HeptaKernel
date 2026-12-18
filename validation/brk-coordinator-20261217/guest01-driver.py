import hashlib,json,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
payload=json.loads((TASK/"payload.json").read_bytes())
sys.path.insert(0,str(TASK/"source/tests"))
def identity(path):
 p=Path(path).resolve();raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
report=dict(schema="heptakernel.brk-coordinator-physical-execution.v1",status="FAIL",source_checkpoint=payload["source_checkpoint"],started_ns=time.time_ns(),host_privileged_calls=0,default_syscall_12_route=False,full_linux_acceptance="HOLD")
try:
 assert identity(payload["native_report"]["path"])==payload["native_report"]
 frozen=json.loads(Path(payload["native_freeze"]).read_bytes());assert len(frozen)==3029
 for name,row in frozen.items():assert identity(Path(payload["native_source"])/name)==row
 import test_guest_brk_coordinator_qemu as campaign
 result=campaign.run(TASK/"output",Path(payload["native_report"]["path"]),Path(payload["qemu"]))
 checked=campaign.verify_saved(TASK/"output/report.json")
 assert result==checked
 for name,row in frozen.items():assert identity(Path(payload["native_source"])/name)==row
 for row in payload["files"]:
  p=TASK/"source"/row["path"];raw=p.read_bytes()
  assert len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["sha256"]
 assert identity(payload["native_report"]["path"])==payload["native_report"]
 report.update(status="PASS",counts=result["counts"],campaign_report=identity(TASK/"output/report.json"),complete_saved_verifier_passed=True,native_source_files_unchanged=3029,extension_source_files_unchanged=3,physical_component_qualified=True)
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["ended_ns"]=time.time_ns();save(TASK/"execution-report.json",report);print(json.dumps(report,sort_keys=True),flush=True)
