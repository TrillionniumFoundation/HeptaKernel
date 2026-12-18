import hashlib,json,sys,time,traceback
from argparse import Namespace
from pathlib import Path
TASK=Path(__file__).resolve().parent;SOURCE=TASK/"source";OUT=TASK/"output";OUT.mkdir(exist_ok=False)
sys.path[:0]=[str(SOURCE/"tools"),str(SOURCE/"tests"),str(SOURCE)]
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
report=dict(schema="heptakernel.brk-coordinator-component-build-execution.v1",status="FAIL",
 source_checkpoint="c6e1800ede10606e98ccd97a2ba5e0c13802c0b8",native_entrypoint_executions=0,
 privileged_host_calls=0,physical_commits=0,guest_executions=0,default_syscall_12_route=False,
 full_linux_acceptance="HOLD",started_ns=time.time_ns())
try:
 frozen=json.loads((TASK/"source-freeze.json").read_bytes())
 for name,row in frozen.items():assert identity(SOURCE/name)==row
 import disk_init_brk_coordinator_build_support as native
 tc=Path("/home/qian-qi/heptakernel-284970-build/toolchains")
 args=Namespace(core_compiler=tc/"core-compiler/native-compiler",
   kernel_compiler_dir=tc/"kernel-compiler",views_compiler_dir=tc/"link-views-compiler",
   disjoint_compiler_dir=tc/"link-disjoint-compiler",vm_views_compiler_dir=tc/"vm-views-compiler")
 result=native.build(OUT/"native",args)
 assert result["status"]=="COMPILED"
 prior_path=Path("/data/heptakernel-284970-build/brk-coordinator-native-03/output/native/report.json")
 prior_identity=identity(prior_path)
 assert prior_identity["sha256"]=="67c3b43a3ab30328a2062a93f31055181e02c0299c7bb8eced550fa225c8226c"
 prior=json.loads(prior_path.read_bytes())
 providers={}
 for name in native.OBJECT_ORDER:
  if name=="coordinator":continue
  old=prior["selected_objects"][name];new=result["selected_objects"][name]
  assert identity(old["path"])["sha256"]==old["sha256"]==new["sha256"]==identity(new["path"])["sha256"]
  providers[name]=dict(previous=old,current=new,object_bytes_identical=True)
 assert len(providers)==7 and identity(prior_path)==prior_identity
 report["previous_native_report"]=prior_identity
 report["preserved_provider_objects"]=providers
 report["previous_required_component_stack_bytes"]=prior["stack"]["required_stack_bytes"]
 report["current_required_component_stack_bytes"]=result["stack"]["required_stack_bytes"]
 saved=native.verify_saved(OUT/"native/report.json")
 assert json.loads(json.dumps(result))==saved
 for name,row in frozen.items():assert identity(SOURCE/name)==row
 report.update(status="COMPILED",native_report=identity(OUT/"native/report.json"),
   selected_objects=result["selected_objects"],selected_native_object_count=result["native_object_count"],
   ordinary_gate_objects=result["ordinary_selected_object_count"],ordinary_gate_records=result["ordinary_selected_abi_records"],
   caller_contract=result["caller_contract"],caller_abi_records=result["caller_abi_records"],
   caller_relocations=result["caller_external_relocations"],stack=result["stack"],
   source_files_reread=len(frozen),source_files_unchanged=True,complete_saved_verifier_passed=True,
   runtime_qualified=False,physical_commit_qualified=False,ordinary_execution_qualified=False)
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["ended_ns"]=time.time_ns();(OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print(json.dumps({k:report.get(k) for k in ("status","error","selected_native_object_count","ordinary_gate_objects",
    "caller_abi_records","caller_relocations","source_files_reread","native_entrypoint_executions","guest_executions")}),flush=True)
