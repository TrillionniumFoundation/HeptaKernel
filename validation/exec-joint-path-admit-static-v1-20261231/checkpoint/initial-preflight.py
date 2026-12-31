from pathlib import Path
import ast,hashlib,importlib.util,json,sys
ROOT=Path("/tmp/HeptaKernel-joint-admit-static-532aafcf-v1")
SOURCE=ROOT/"source"
target=SOURCE/"tools/build_disk_init_exec_joint_path_admit_static_v1.py"
def identity(path):
 raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
blocked=[]
def audit(event,args):
 if event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","os.posix_spawnp","ctypes.dlopen","ctypes.dlsym","mmap.__new__") or event.startswith("socket."):
  blocked.append(event);raise RuntimeError("Source preflight forbids external execution")
sys.addaudithook(audit)
report=dict(schema="heptakernel.exec-joint-admission-builder-source-preflight.v1",status="FAIL",builder=identity(target),compiler_invocations=0,subject_executions=0,guest_executions=0,previous_graph_qualification_imported=False)
try:
 oldtree=ast.parse((SOURCE/"tools/build_disk_init_exec_joint_path_reserve_static_v1.py").read_bytes())
 newtree=ast.parse(target.read_bytes())
 names=("ordinary_sources","compile_ordinary","compile_frame_graph","bind_frame_abi","retain_process_results","retain_timed_out_process")
 retained={}
 for name in names:
  old=[n for n in oldtree.body if isinstance(n,ast.FunctionDef) and n.name==name]
  new=[n for n in newtree.body if isinstance(n,ast.FunctionDef) and n.name==name]
  assert len(old)==len(new)==1 and ast.dump(old[0],include_attributes=False)==ast.dump(new[0],include_attributes=False),name
  retained[name]=hashlib.sha256(ast.dump(new[0],include_attributes=False).encode()).hexdigest()
 old=[n for n in oldtree.body if isinstance(n,ast.FunctionDef) and n.name=="execution_observer"][0]
 new=[n for n in newtree.body if isinstance(n,ast.FunctionDef) and n.name=="execution_observer"][0]
 assert ast.dump(old,include_attributes=False).replace("twenty-two","twenty-four")==ast.dump(new,include_attributes=False)
 spec=importlib.util.spec_from_file_location("joint24_source_preflight",target)
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 bindings=module.source_bindings()
 qualification,catalog,core_catalog=module.capture.qualify(ROOT/"restored-ai395-18/toolchains")
 paths=module.source_paths(catalog,core_catalog)
 assert not blocked and not module.FOREIGN_TRANSPORT_ACCESS
 report.update(status="SOURCE_BOUND",source_bindings=bindings,qualified_compilers=qualification,
  declared_source_count=len(paths),declared_sources={str(p.relative_to(SOURCE)):identity(p) for p in paths},
  unchanged_original_function_asts=retained,execution_guard_only_object_count_wording_changed=True,
  object_order=list(module.ORDER),planned_compiler_invocations=48)
except BaseException as error:
 report["error"]=repr(error);raise
finally:
 report["blocked_operations"]=blocked
 (ROOT/"builder-source-preflight.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(dict(status=report["status"],builder=report["builder"],declared_source_count=report["declared_source_count"],objects=len(module.ORDER),retained_original_functions=list(retained),compiler_invocations=0),sort_keys=True))
