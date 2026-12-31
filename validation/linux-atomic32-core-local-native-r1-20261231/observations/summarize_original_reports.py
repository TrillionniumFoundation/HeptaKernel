import hashlib,json
from pathlib import Path
root=Path("/tmp/heptakernel-a10c-atomic32-core-local-execution-r1")
def identity(p):
 raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
operation=json.loads((root/"campaign/operation.json").read_bytes())
readback=json.loads((root/"campaign/readback.json").read_bytes())
outer=json.loads((root/"outer/execution.json").read_bytes())
assert operation["status"]==readback["status"]=="PASS" and outer["exit_code"]==0
assert len(operation["commands"])==13 and outer["component_counts"]=="ORIGINAL_TERMINAL_OBSERVED"
variants=[]
for row in readback["variants"]:
 folder=root/"campaign/atomic32-core"/row["variant"]
 report=json.loads((folder/"native/report.json").read_bytes())
 execution=report["execution"]
 variants.append(dict(variant=row["variant"],readback_status=row["status"],
  original_native_status=report["status"],subject_returns=row["observed_subject_calls"],
  reference_returns=row["observed_reference_calls"],native_call_count_known=report["native_call_count_known"],
  sequential_cases=execution["sequential_cases"],concurrent_trials=execution["concurrent_trials"],
  mixed_set_rmw_trials=execution["mixed_set_rmw_trials"],first_failure=execution.get("first_failure"),
  build_report=identity(folder/"build/report.json"),native_report=identity(folder/"native/report.json"),
  worker_result=identity(folder/"native/worker-result.json"),
  raw_case_stream=identity(Path(execution["case_stream"]["path"]))))
summary=dict(schema="heptakernel.atomic32-local-native-observation-summary.v1",status="PASS",
 derived_from_original_reports_not_a_replacement=True,operation=identity(root/"campaign/operation.json"),
 readback=identity(root/"campaign/readback.json"),outer_execution=identity(root/"outer/execution.json"),
 compiler_profile="hepta.hia.program.kcas32.v1",
 compiler_sha256="cf241525bbb6aee70e9ed0bd51efaed133abae8df6c412a2418b23ad1ff27c05",
 variants=variants,totals=operation["totals"],commands=len(operation["commands"]),
 guards=[dict(label=r["label"],exit_code=r["exit_code"],refused_before_output=r["guard_refused_before_output"])
  for r in operation["commands"] if r["label"].startswith("guard-")],
 new_provider_qualification_invocations=0,new_provider_native_subject_invocations=0,guest_executions=0,
 scope="Original Linux C comparison for 23 HIA atomic32 core helpers on owned aligned ordinary x86-64 RAM.",
 full_linux_acceptance="HOLD",default_runtime_adopted=False,weak_memory_model_proof_claimed=False)
path=root/"observation-summary.json"
with path.open("x") as stream:stream.write(json.dumps(summary,sort_keys=True,indent=2)+"\n")
print(json.dumps(dict(status="PASS",summary=identity(path)),sort_keys=True))
