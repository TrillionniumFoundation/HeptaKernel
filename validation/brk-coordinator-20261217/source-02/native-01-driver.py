import ast,hashlib,importlib.util,json,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
SOURCE=TASK/"source";OUT=TASK/"output";OUT.mkdir(exist_ok=False)
sys.path[:0]=[str(SOURCE/"tools"),str(SOURCE/"tests"),str(SOURCE)]
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def saved(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
report=dict(schema="heptakernel.brk-coordinator-native-compile-preflight.v1",status="FAIL",
 native_entrypoint_executions=0,privileged_host_calls=0,physical_commits=0,guest_executions=0,
 default_syscall_12_route=False,full_linux_acceptance="HOLD",started_ns=time.time_ns())
try:
 frozen=json.loads((TASK/"source-freeze.json").read_bytes())
 for name,row in frozen.items():assert identity(SOURCE/name)==row
 author=SOURCE/"tools/author_disk_init_brk_coordinator.py"
 ast.parse(author.read_bytes());compile(author.read_bytes(),str(author),"exec")
 spec=importlib.util.spec_from_file_location("brk_coordinator_author",author)
 mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
 generated,abi=mod.compose()
 assert generated==(SOURCE/"src/disk_init_brk_coordinator.hepta").read_bytes()
 assert (json.dumps(abi,indent=2,sort_keys=True)+"\n").encode()==(SOURCE/"compatibility/disk-init-brk-coordinator-abi.json").read_bytes()
 import bootstrap_hia_vm_views as vm
 import disk_init_anon_coordinator_build_support as old
 compiler_dir=Path("/home/qian-qi/heptakernel-284970-build/toolchains/vm-views-compiler")
 report["compiler_qualification"]=vm.validate_compiler(compiler_dir)
 report["compiler"]=identity(compiler_dir/"compiler-rebuilt-2")
 imports={
 "native_disk_init_combined_ownership":([6,6,6],1,10,2),
 "native_disk_init_brk_init":([6,7,1],1,14,1),
 "native_disk_init_brk_plan":([6,7,1],1,14,1),
 "native_disk_init_brk_finish":([7,6,1],1,14,1),
 "native_disk_init_brk_shadow":([6,7,7],1,14,1),
 "native_disk_init_pmm_pages":([6,7,7],3,14,1),
 "native_disk_init_anon_publish":([6,7,6],1,30,1),
 "native_disk_init_anon_zero":([6,6,6],1,30,1)}
 exports={"native_disk_init_brk_attach":([6,7,1],1,14,0),
          "native_disk_init_brk_syscall":([6,6,7],1,30,0)}
 report["source"]=identity(SOURCE/"src/disk_init_brk_coordinator.hepta")
 report["abi"]=identity(SOURCE/"compatibility/disk-init-brk-coordinator-abi.json")
 report["caller"]=old.compile_source(OUT/"caller",compiler_dir/"compiler-rebuilt-2",generated,
    imports=imports,exports=exports,name="brk-coordinator")
 row=report["caller"]
 assert row["empty_PATH_identical_compiles"]==2
 assert len(row["contract"]["records"])==10 and len(row["contract"]["relocations"])==9
 assert row["actual_privileged_executions"]==0
 assert report["compiler"]==identity(compiler_dir/"compiler-rebuilt-2")
 for name,item in frozen.items():assert identity(SOURCE/name)==item
 report.update(status="COMPILED",native_compiler_invocations=2,source_files_reread=len(frozen),
    all_source_and_compiler_bytes_unchanged=True,object_inspected_only=True,
    native_runtime_qualified=False,physical_commit_qualified=False,ordinary_execution_qualified=False)
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["ended_ns"]=time.time_ns()
 report["artifacts"]={str(p.relative_to(OUT)):identity(p) for p in sorted(OUT.rglob("*")) if p.is_file() and p!=OUT/"report.json"}
 saved(OUT/"report.json",report)
 print(json.dumps({k:report.get(k) for k in ("status","error","native_compiler_invocations","source_files_reread","native_entrypoint_executions","guest_executions")},sort_keys=True),flush=True)
