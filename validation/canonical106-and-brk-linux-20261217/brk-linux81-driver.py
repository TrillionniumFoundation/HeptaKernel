import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
A=Path("/data/heptakernel-284970-build/brk-exact-git-5acb631-73")
ROOT=A/"source";EV=A/"execution81"
COMMIT="5acb631c31252efc6cc7bcb46b34be48a49f307e";TREE="3a21e6057691613ff24665c1b0e9dbaa644cf5be"
def identity(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def save(path,value):
 with Path(path).open("x") as stream:json.dump(value,stream,indent=2,sort_keys=True);stream.write("\n")
manifest=A/"materialized-source-inputs.json";manifest_id=identity(manifest)
source=json.loads(manifest.read_bytes());assert len(source)==3054
stage=A/"report.json";stage_id=identity(stage);staged=json.loads(stage.read_bytes())
assert staged["status"]=="PASS" and staged["source_commit"]==COMMIT and staged["source_tree"]==TREE
assert staged["source_manifest"]==manifest_id and staged["full_git_checkout"] is False
assert staged["all_materialized_files_have_skip_worktree_false"] is True
def check_sources():
 assert identity(manifest)==manifest_id and identity(stage)==stage_id
 current={}
 for path in ROOT.rglob("*"):
  if path.is_relative_to(ROOT/".git") or path.is_relative_to(ROOT/"build"):continue
  assert not path.is_symlink(),str(path)
  if path.is_file():current[str(path.relative_to(ROOT))]=identity(path)
 assert current==source
 assert subprocess.check_output(["/usr/bin/git","rev-parse","HEAD"],cwd=ROOT).strip().decode()==COMMIT
 assert subprocess.check_output(["/usr/bin/git","rev-parse","HEAD^{tree}"],cwd=ROOT).strip().decode()==TREE
 clean=subprocess.run(["/usr/bin/git","status","--porcelain","--untracked-files=all"],cwd=ROOT,capture_output=True,check=True)
 assert clean.stdout==clean.stderr==b""
 return len(current)
tool_manifest=Path("/data/heptakernel-284970-build/native106-3d282b5fc6ba/evidence/stage-init-report.json")
tool_manifest_id=identity(tool_manifest);tool_rows=json.loads(tool_manifest.read_bytes())["tools"]
def check_tools():
 assert identity(tool_manifest)==tool_manifest_id
 for old in tool_rows:
  actual=identity(old["path"])
  assert all(actual[k]==old[k] for k in ("bytes","sha256","git_blob_sha1")),old["path"]
 return len(tool_rows)
commands=[]
def run(name,argv,timeout):
 started=time.monotonic();row=dict(name=name,argv=argv,cwd=str(ROOT),timeout_seconds=timeout,exit_code=None)
 save(EV/(name+".command.json"),row)
 try:
  with (EV/(name+".stdout")).open("xb") as out,(EV/(name+".stderr")).open("xb") as err:
   done=subprocess.run(argv,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=timeout)
  row["exit_code"]=done.returncode
 finally:
  row.update(duration_seconds=time.monotonic()-started,stdout=identity(EV/(name+".stdout")),stderr=identity(EV/(name+".stderr")))
  save(EV/(name+".status.json"),row);commands.append(row)
 assert row["exit_code"]==0,(name,row["exit_code"])
 return row

makefile=EV/"brk_coordinator_linux.mk"
expected_makefile_git="76493eecb47a510c1d23bb56b0760a4389b2a288"
selected=Path("/data/heptakernel-284970-build/native105-8d254b2dcefd/output/linux-ofd-reference105/report.json")
make77=A/"execution77/summary.json"
make77_id=identity(make77)
qualified=json.loads(make77.read_bytes())
assert qualified["status"]=="CURRENT_GIT_BRK_MAKE_AND_SAVED_CI_PASS"
assert qualified["source_commit"]==COMMIT and qualified["source_tree"]==TREE
input_reports=qualified["reports"]
def check_inputs():
 assert identity(make77)==make77_id
 assert identity(makefile)["git_blob_sha1"]==expected_makefile_git
 for name,row in input_reports.items():assert identity(row["path"])==row,name
 assert identity(selected)["sha256"]=="f973795bcaf3c87388d4a993ea4a679b17f096505e51f7bd6c4869dabb45e89b"
 return dict(make77=make77_id,reports=input_reports,selected_reference=identity(selected),external_makefile=identity(makefile))
report=dict(schema="heptakernel.brk-current-git-linux-make-qualification.v1",status="RUNNING",
 source_commit=COMMIT,source_tree=TREE,source_manifest=manifest_id,materialization=stage_id,
 external_make_entry_source_commit="aacaf602b5a9ac723d84607e34bed2ec2b667286",
 external_make_entry_git=expected_makefile_git,external_make_entry_used=True,
 shallow=True,sparse=True,full_git_checkout=False,public_github_actions_executed=False,
 new_native_graph_built=False,new_HIA_guest_boots=0,default_syscall_12_route=False,
 full_hia_rewrite_complete=False,full_linux_acceptance="HOLD",commands=commands,
 existing_current_git_HIA_report_reused=True,private_tmp_mounted=True)
started=time.monotonic()
try:
 assert identity("/usr/bin/python3.12")["sha256"]=="6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410"
 assert os.environ["GITHUB_SHA"]==COMMIT and "LD_LIBRARY_PATH" not in os.environ and "LD_PRELOAD" not in os.environ
 report["source_files_before"]=check_sources();report["pinned_tools_before"]=check_tools()
 report["original_inputs_before"]=check_inputs()
 output=ROOT/"build/brk-coordinator-linux81"
 assert not output.exists() and not output.is_symlink()
 make=["/usr/bin/make","--jobs=2","--output-sync=target","-f",str(ROOT/"Makefile"),"-f",str(makefile)]
 variables=dict(PYTHON=sys.executable,QEMU="/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu",
  DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT=input_reports["guest"]["path"],
  DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE=str(selected),
  DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT=str(output))
 run("fresh-linux-make",[*make,"test-linux-brk-coordinator",*[name+"="+value for name,value in variables.items()]],1200)
 result=json.loads((output/"report.json").read_bytes())
 actual_id=identity(output/"report.json")
 assert result["status"]=="PASS"
 assert result["counts"]==dict(host_processes=2,host_target_brk_calls=47,host_setup_brk_queries=2,
  pinned_linux_boots=4,pinned_target_brk_calls=94,pinned_setup_brk_queries=4,
  pinned_real_SIGSEGV_observations=8,original_HIA_guest_boots_reverified=4,new_HIA_guest_boots=0)
 assert result["scope"]["exact_resource_exhaustion_thresholds_claimed_equal"] is False
 assert result["scope"]["default_runtime_qualified"] is False and result["scope"]["full_linux_acceptance"]=="HOLD"
 assert all(result["hia_report"][k]==input_reports["guest"][k] for k in ("path","bytes","sha256"))
 run("saved-linux-make",[*make,"verify-linux-brk-coordinator","PYTHON="+sys.executable,
  "DISK_INIT_BRK_COORDINATOR_LINUX_REPORT="+str(output/"report.json")],300)
 assert identity(output/"report.json")==actual_id
 report.update(status="CURRENT_GIT_BRK_LINUX_MAKE_AND_SAVED_READBACK_PASS",
  campaign_report=actual_id,actual_counts=result["counts"],scope=result["scope"],
  complete_original_saved_reader_passed=True)
except BaseException as error:
 report.update(status="FAILED",error=repr(error),traceback=traceback.format_exc());traceback.print_exc()
finally:
 try:
  report["source_files_after"]=check_sources();report["pinned_tools_after"]=check_tools()
  report["original_inputs_after"]=check_inputs()
 except BaseException as error:report.update(status="FAILED",final_identity_error=repr(error));traceback.print_exc()
 report["duration_seconds"]=time.monotonic()-started;save(EV/"summary.json",report)
 print(json.dumps({k:report[k] for k in ("status","error","final_identity_error","duration_seconds","actual_counts","source_files_after","pinned_tools_after") if k in report},sort_keys=True),flush=True)
sys.exit(0 if report["status"]=="CURRENT_GIT_BRK_LINUX_MAKE_AND_SAVED_READBACK_PASS" else 1)
