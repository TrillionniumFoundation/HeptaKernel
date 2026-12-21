#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject drift in historical and current workspace-builder provenance."""
import argparse,ast,copy,json,shutil,subprocess,sys,tempfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import default_task_workspace_builder_basis as basis
import default_task_workspace_memory_build_support as ram
import default_task_workspace_mapping_build_support as mapping
import default_task_workspace_retirement_owner_v2_build_support as retirement
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--output",type=Path)
 args=parser.parse_args();controls=[];positives=[]
 def bound(root):
  return basis.binding(root,live_memory_builder=root/basis.DISK_PATH,live_workspace_builder=root/basis.WORKSPACE_PATH)
 def reject(name,call):
  try:call()
  except (AssertionError,ValueError,FileNotFoundError):controls.append(name)
  else:raise AssertionError(("drift admitted",name))
 live=bound(ROOT)
 assert live["historical_fixtures_executed"] is False
 assert live["current_disk_builder"]["sha256"]==basis.CURRENT_DISK["sha256"]
 assert live["original_adaptation_function"]==basis.ADAPTATION
 for name,module in (("memory",ram),("mapping",mapping),("retirement-v2",retirement)):
  module.source_binding();positives.append(name)
 for name in (basis.DISK_FIXTURE,basis.WORKSPACE_FIXTURE):
  assert ROOT/name in ram.source_paths() and ROOT/name in mapping.source_paths()
 assert {getattr(module,"__file__",None) for module in sys.modules.values()}.isdisjoint(
  {str(ROOT/basis.DISK_FIXTURE),str(ROOT/basis.WORKSPACE_FIXTURE)})
 old=(ROOT/basis.WORKSPACE_FIXTURE).read_bytes()
 current=(ROOT/basis.WORKSPACE_PATH).read_bytes()
 names=[n.name for n in ast.parse(old).body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))]
 assert names==[n.name for n in ast.parse(current).body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))]
 unchanged=[]
 for name in names:
  if name in ("source_paths","source_binding"):continue
  assert basis.function_bytes(old,name)==basis.function_bytes(current,name),name
  unchanged.append(name)
 originals={name:(ROOT/name).read_bytes() for name in
  (basis.DISK_PATH,basis.WORKSPACE_PATH,basis.DISK_FIXTURE,basis.WORKSPACE_FIXTURE)}
 with tempfile.TemporaryDirectory(prefix="workspace-builder-basis-") as temporary:
  root=Path(temporary)
  for name,raw in originals.items():
   path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
  state=bound(root);positives.append("independent-complete-copy")
  for name,raw in originals.items():
   path=root/name;path.write_bytes(raw+b"\n# unrelated source drift\n")
   reject("complete-file-drift:"+name,lambda:bound(root))
   path.write_bytes(raw)
  for destination,source in ((basis.DISK_FIXTURE,basis.DISK_PATH),(basis.DISK_PATH,basis.DISK_FIXTURE),
                             (basis.WORKSPACE_FIXTURE,basis.WORKSPACE_PATH),(basis.WORKSPACE_PATH,basis.WORKSPACE_FIXTURE)):
   path=root/destination;path.write_bytes(originals[source])
   reject("historical-current-substitution:"+destination,lambda:bound(root))
   path.write_bytes(originals[destination])
  path=root/basis.DISK_PATH;raw=originals[basis.DISK_PATH]
  changed=raw.replace(b"def adapted_source(",b"def wrong_adapted_source(",1)
  assert changed!=raw;path.write_bytes(changed)
  reject("current-adaptation-function-drift",lambda:bound(root));path.write_bytes(raw)
  reject("live-builder-path-is-historical-fixture",lambda:basis.binding(root,
   live_memory_builder=root/basis.DISK_FIXTURE,live_workspace_builder=root/basis.WORKSPACE_PATH))
  reject("live-workspace-path-is-historical-fixture",lambda:basis.binding(root,
   live_memory_builder=root/basis.DISK_PATH,live_workspace_builder=root/basis.WORKSPACE_FIXTURE))
  for workspace,pin,name in ((False,basis.HISTORICAL_DISK,basis.DISK_PATH),(True,basis.HISTORICAL_WORKSPACE,basis.WORKSPACE_PATH)):
   row=dict(path=name,**pin)
   assert basis.basis_row(row,state,workspace=workspace)["sha256"]==pin["sha256"]
   for key,value in (("path","tests/wrong.py"),("bytes",pin["bytes"]+1),("sha256","0"*64),("git_blob_sha1","0"*40)):
    changed=dict(row);changed[key]=value
    reject("basis-row-drift:"+str(workspace)+":"+key,lambda changed=changed,workspace=workspace:basis.basis_row(changed,state,workspace=workspace))
  changed=dict(path=basis.DISK_PATH,**basis.HISTORICAL_DISK,ref="0"*40)
  reject("historical-release-ref-drift",lambda:basis.basis_row(changed,state,workspace=False))
  changed=dict(path=basis.WORKSPACE_PATH,**basis.HISTORICAL_WORKSPACE,ref="4ae54efdf34ccb95401f1f1810d31331fe3efb00")
  reject("invented-workspace-release-ref",lambda:basis.basis_row(changed,state,workspace=True))
  alias=root/"same-historical-bytes.txt";alias.write_bytes(originals[basis.DISK_FIXTURE])
  fake=copy.deepcopy(state);fake["historical_disk_builder"]["fixture"]["path"]=str(alias)
  reject("historical-fixture-path-substitution",lambda:basis.basis_row(
   dict(path=basis.DISK_PATH,**basis.HISTORICAL_DISK),fake,workspace=False))
  path=root/basis.DISK_FIXTURE;path.unlink();path.symlink_to(alias)
  reject("historical-fixture-symlink",lambda:bound(root));path.unlink();path.write_bytes(originals[basis.DISK_FIXTURE])
  assert bound(root)==state
 for flag in ("-O","-OO"):
  result=subprocess.run([sys.executable,"-I","-S",flag,"-B",str(ROOT/"tests/default_task_workspace_builder_basis.py")],capture_output=True,timeout=30)
  assert result.returncode!=0 and b"Workspace provenance requires assertions" in result.stderr
  controls.append("optimized-helper-refused:"+flag)
 assert bound(ROOT)==live
 for name,raw in originals.items():assert (ROOT/name).read_bytes()==raw
 report=dict(schema="heptakernel.workspace-builder-source-basis-regression.v1",status="PASS",
  positive_controls=positives,negative_controls=controls,negative_control_count=len(controls),
  unchanged_original_workspace_functions=unchanged,unchanged_original_workspace_function_count=len(unchanged),
  historical_fixtures_executed=False,native_subject_calls=0,compiler_invocations=0,guest_executions=0,
  binding=live,inputs={str(path.relative_to(ROOT)):dict(path=str(path),**basis.bytes_identity(path.read_bytes()))
   for path in sorted(basis.source_paths(ROOT)|{Path(__file__),Path(mapping.__file__)})})
 if args.output:
  out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
  (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print(json.dumps({key:report[key] for key in ("status","negative_control_count","unchanged_original_workspace_function_count","native_subject_calls")}),flush=True)
if __name__=="__main__":main()
