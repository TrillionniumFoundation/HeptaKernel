import ast, hashlib, importlib.util, json, os, stat, sys, time, traceback
from pathlib import Path
DATA=json.loads(sys.stdin.buffer.read())
B=Path(DATA["base"])
R=B/"HeptaKernel"
Q=B/"qualified-tools"
OUT=B/"preflight-r1"
TMP=OUT/"temporary"
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize
for p in (B,R,Q,OUT,TMP):
 assert p.is_absolute() and p==p.resolve(),str(p)
for p in (OUT,TMP):
 assert all(p!=x and not p.is_relative_to(x) and not x.is_relative_to(p) for x in (R,Q))
assert not OUT.exists() and not TMP.exists()
assert os.environ["TMPDIR"]==str(TMP)
OUT.mkdir()
TMP.mkdir()
(OUT/"driver.py").write_text(DATA["driver"])
(OUT/"request-input.json").write_text(json.dumps(DATA,indent=2,sort_keys=True)+"\n")
def identity(path):
 path=Path(path)
 raw=path.read_bytes()
 assert path.is_file() and not path.is_symlink()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=stat.S_IMODE(path.stat().st_mode))
def inventory(root):
 return {str(p.relative_to(root)):identity(p) for p in sorted(root.rglob("*")) if p.is_file()}
source_before=inventory(R)
tools_before=inventory(Q)
assert len(source_before)==57 and len(tools_before)==9
declared_preparation=json.loads((B/"builder-source-preparation-r1/source-inventory.json").read_bytes())
for name,row in source_before.items():
 expected=declared_preparation[name]
 assert all(row[k]==expected[k] for k in ("path","bytes","sha256","mode")),name
assert set(source_before)==set(declared_preparation)
phase=["stdlib-ctypes-initialization"]
events=[]
reads=set()
tool_reads=set()
attempted_missing=[]
forbidden=[]
def audit(event,args):
 if event=="open":
  raw,mode,flags=args
  if not isinstance(raw,(str,bytes,os.PathLike)):
   return
  p=Path(os.fsdecode(raw)).absolute()
  write=any(c in (mode or "") for c in "wax+") or bool(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND))
  if write:
   if not p.is_relative_to(OUT):
    forbidden.append(dict(event=event,phase=phase[0],path=str(p),mode=mode,flags=flags))
    raise AssertionError(("write outside audit output",str(p)))
  elif phase[0]=="preflight":
   if p.is_relative_to(R):
    if p.is_file():
     reads.add(str(p.relative_to(R)))
    else:
     attempted_missing.append(dict(path=str(p),mode=mode,flags=flags,phase=phase[0]))
   elif p.is_relative_to(Q) and p.is_file():
    tool_reads.add(str(p.relative_to(Q)))
 elif event.startswith("ctypes."):
  item=dict(event=event,phase=phase[0],args=[repr(a) for a in args])
  events.append(item)
  allowed=phase[0]=="stdlib-ctypes-initialization" and event=="ctypes.dlopen" and args==(None,) and sum(e["event"]=="ctypes.dlopen" for e in events)==1
  if not allowed:
   forbidden.append(item)
   raise AssertionError(("forbidden ctypes event",item))
 elif event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","os.spawn","pty.spawn"):
  item=dict(event=event,phase=phase[0],args=[repr(a) for a in args])
  forbidden.append(item)
  raise AssertionError(("forbidden child",item))
sys.addaudithook(audit)
report=dict(schema="heptakernel.time64-values-v1-source-preflight.v1",status="RUNNING",
 output=str(OUT),source_root=str(R),tool_root=str(Q),python=identity(Path(sys.executable).resolve()),
 python_version=sys.version,python_flags=dict(isolated=sys.flags.isolated,no_site=sys.flags.no_site,
 dont_write_bytecode=sys.dont_write_bytecode,optimize=sys.flags.optimize),
 output_and_TMPDIR_canonical_and_disjoint=True,physical_sources=57,direct_qualification_files=9,
 source_tests=0,model_tests=0,hia_compilers=0,decoders=0,native_gate_calls=0,
 subject_library_loads=0,subject_calls=0,privileged_subject_operations=0,guest_executions=0)
error=None
try:
 before_modules=set(sys.modules)
 import ctypes
 stdlib_modules={}
 for name in sorted(set(sys.modules)-before_modules):
  module=sys.modules[name]
  path=getattr(module,"__file__",None)
  if path and Path(path).is_file():
   stdlib_modules[name]=identity(Path(path).resolve())
 report["stdlib_ctypes_module_files"]=stdlib_modules
 report["stdlib_ctypes_initialization_events"]=list(events)
 report["stdlib_ctypes_initialization_completed"]=True
 runtime=OUT/"stdlib-initialization-inputs"
 runtime.mkdir()
 for number,(name,row) in enumerate(stdlib_modules.items()):
  dest=runtime/(str(number)+"-"+Path(row["path"]).name)
  dest.write_bytes(Path(row["path"]).read_bytes())
  dest.chmod(row["mode"])
  assert identity(Path(row["path"]))==row
  report.setdefault("stdlib_input_copies",{})[name]=identity(dest)
 phase[0]="preflight"
 begin=len(events)
 sys.path[:0]=[str(R/"tests"),str(R/"tools")]
 entry=R/"tests/linux_time64_values_v1_build_support.py"
 spec=importlib.util.spec_from_file_location("time64_builder_preflight_subject",entry)
 module=importlib.util.module_from_spec(spec)
 sys.modules[spec.name]=module
 spec.loader.exec_module(module)
 binding=module.source_binding()
 paths=module.source_paths()
 compilers=dict(core=module.identity(Q/"core/native-compiler-rebuilt-2"),
  disjoint=module.identity(Q/"disjoint/compiler-rebuilt-2"))
 qualified=module.qualifications(compilers)
 helper_reads=sorted(reads)
 helper_tool_reads=sorted(tool_reads)
 frozen={}
 for path in paths:
  assert path.is_file() and not path.is_symlink() and path.is_relative_to(R)
  frozen[str(path.relative_to(R))]=identity(path)
 assert len(paths)==len(frozen)==57
 assert set(frozen)==set(source_before)==reads
 assert len(tool_reads)==9 and tool_reads==set(tools_before)
 assert all(frozen[name]==source_before[name] for name in frozen)
 modules={}
 for name,obj in sorted(sys.modules.items()):
  path=getattr(obj,"__file__",None)
  if path and Path(path).resolve().is_relative_to(R):
   resolved=Path(path).resolve()
   assert str(resolved.relative_to(R)) in frozen
   modules[name]=identity(resolved)
 assert len(modules)==12
 assert events[begin:]==[] and forbidden==[]
 report.update(status="PASS",binding=binding,qualifications=qualified,
  declared_source_count=len(paths),actual_source_count=len(reads),actual_source_reads=sorted(reads),
  direct_helper_source_reads=helper_reads,direct_helper_tool_reads=helper_tool_reads,
  actual_tool_reads=sorted(tool_reads),actual_project_module_count=len(modules),project_modules=modules,
  source_freeze=frozen,preflight_new_ctypes_events=0,preflight_new_child_processes=0,
  public_pure_calls=["source_binding","source_paths","qualifications"])
except BaseException as caught:
 error=caught
 report.update(status="FAIL",error=repr(caught),traceback=traceback.format_exc())
finally:
 phase[0]="final-readback"
 source_after=inventory(R)
 tools_after=inventory(Q)
 report["source_before"]=source_before
 report["source_after"]=source_after
 report["tools_before"]=tools_before
 report["tools_after"]=tools_after
 report["all_source_bytes_and_modes_unchanged"]=source_before==source_after
 report["all_tool_bytes_and_modes_unchanged"]=tools_before==tools_after
 report["whole_process_ctypes_events"]=events
 report["whole_process_ctypes_event_count"]=len(events)
 report["whole_process_child_processes"]=0
 report["forbidden_events"]=forbidden
 report["attempted_missing_source_reads"]=attempted_missing
 report["input_differences"]={k:dict(before=source_before.get(k),after=source_after.get(k)) for k in set(source_before)|set(source_after) if source_before.get(k)!=source_after.get(k)}
 if not report["all_source_bytes_and_modes_unchanged"] or not report["all_tool_bytes_and_modes_unchanged"]:
  report["status"]="FAIL"
  error=error or AssertionError("input mutation")
 (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 (OUT/"audit-events.json").write_text(json.dumps(dict(ctypes=events,forbidden=forbidden,missing_reads=attempted_missing),indent=2,sort_keys=True)+"\n")
 print(json.dumps(dict(status=report["status"],report=identity(OUT/"report.json"),
  declared=report.get("declared_source_count"),actual=report.get("actual_source_count"),
  project_modules=report.get("actual_project_module_count"),qualification_files=9,
  whole_process_ctypes_events=len(events),preflight_new_ctypes_events=report.get("preflight_new_ctypes_events"),
  compilers=0,decoders=0,gates=0,subjects=0,guests=0),sort_keys=True))
 if error is not None:
  raise error
