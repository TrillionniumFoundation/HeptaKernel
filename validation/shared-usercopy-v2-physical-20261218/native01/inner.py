#!/usr/bin/env python3
import hashlib,json,sys,time,traceback
from pathlib import Path
from types import SimpleNamespace
ROOT=Path("/data/heptakernel-284970-build/brk-coordinator-native-05/source")
OUT=Path(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def identity(p):
 p=Path(p).resolve();b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b),git_blob_sha1=git(b))
def save(p,o):Path(p).write_text(json.dumps(o,sort_keys=True,indent=2)+"\n")
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_brk_coordinator_build_support as brk
import disk_init_shared_usercopy_plan_build_support as plan
import disk_init_shared_usercopy_transfer_build_support as transfer
r=dict(schema="heptakernel.shared-usercopy-v2-fresh-components.v1",status="FAIL",source_commit="23d7cc386a4e68c3764e057e0a5c3f048875eece",source_kind="Exact Git input subset with original qualified brk objects; no new full runtime",native_subject_calls=0,guest_executions=0,default_syscall12_qualified=False,full_linux_acceptance="HOLD")
start=time.monotonic()
try:
 expected=json.loads((OUT/"git-source-manifest.json").read_bytes())
 paths=sorted(set(brk.source_paths())|set(plan.source_paths())|set(transfer.source_paths()))
 inputs={str(p.relative_to(ROOT)):identity(p) for p in paths}
 for name,row in inputs.items():assert row["git_blob_sha1"]==expected[name],("source Git mismatch",name,row["git_blob_sha1"],expected[name])
 r["source_inputs"]=inputs;save(OUT/"source-before.json",inputs)
 old=Path("/data/heptakernel-284970-build/brk-coordinator-native-05/output/native/report.json")
 assert identity(old)["sha256"]=="444be59750fedb9bfbafe5df471f686c21935a0f35e59530167de7173ace3d38"
 built=brk.verify_saved(old);components=brk._load_components(built)
 r["original_brk_native_report"]=identity(old)
 r["original_brk_selected_objects"]=built["selected_objects"]
 args=SimpleNamespace(core_compiler=Path("/home/qian-qi/heptakernel-284970-build/toolchains/core-compiler/native-compiler"),views_compiler_dir=Path("/home/qian-qi/heptakernel-284970-build/toolchains/link-views-compiler"),disjoint_compiler_dir=Path("/home/qian-qi/heptakernel-284970-build/toolchains/link-disjoint-compiler"))
 p=plan.build(OUT/"output/planner",args,components["combined"])
 r["planner_report"]=identity(OUT/"output/planner/report.json")
 t=transfer.build(OUT/"output/transfer",kernel_compiler_dir=Path("/home/qian-qi/heptakernel-284970-build/toolchains/kernel-compiler"))
 r["transfer_report"]=identity(OUT/"output/transfer/report.json")
 plan.verify(p);transfer.verify(t);brk.verify_saved(old)
 assert p["objects"]["ownership"]["object_sha256"]==built["selected_objects"]["combined"]["sha256"]
 assert {str(p.relative_to(ROOT)):identity(p) for p in paths}==inputs
 r.update(status="TWO_NEW_NATIVE_OBJECTS_COMPILED_AND_ORIGINAL_EIGHT_VERIFIED",native_object_count_after_deduplication=10,source_inputs_unchanged=True,original_objects_unchanged=True,original_combined_owner_reused_exactly=True,standalone_transfer_stack=t["stack"])
except BaseException as e:r["error"]=repr(e);traceback.print_exc();raise
finally:
 r["duration_seconds"]=time.monotonic()-start;save(OUT/"report.json",r)
 print(json.dumps({k:r.get(k) for k in ("status","duration_seconds","native_object_count_after_deduplication","error")}),flush=True)
