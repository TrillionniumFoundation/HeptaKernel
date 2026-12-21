#!/usr/bin/env python3
import argparse,datetime,hashlib,json,os,subprocess,sys,time
from pathlib import Path
a=argparse.ArgumentParser();a.add_argument("component");a.add_argument("source",type=Path);a.add_argument("output",type=Path);args=a.parse_args()
root=args.source.resolve();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
def ident(p):
 raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def steps(p):
 lines=p.read_text().splitlines();result=[];i=0;title=None
 while i<len(lines):
  if lines[i].startswith("      - name: "):title=lines[i][14:]
  if lines[i]=="        run: |":
   i+=1;body=[]
   while i<len(lines) and (lines[i].startswith("          ") or lines[i]==""):
    body.append(lines[i][10:] if lines[i] else "");i+=1
   result.append(dict(name=title,run="\n".join(body)+"\n"))
  else:i+=1
 return result
wf=root/".github/workflows"/f"native-default-task-workspace-{args.component}-behavior.yml"
cf=root/".github/workflows"/f"native-default-task-workspace-{args.component}-compile.yml"
jobs=steps(wf)
for row in steps(cf):assert row["run"]==next(j["run"] for j in jobs if j["name"]==row["name"]),row["name"]
def git(*v):return subprocess.check_output(["git","-C",str(root),*v],text=True)
commit=git("rev-parse","HEAD").strip();assert git("status","--porcelain","--untracked-files=all")==""
env=dict(os.environ,GITHUB_SHA=commit,GITHUB_WORKSPACE=str(root),GIT_CONFIG_GLOBAL=str(out/"isolated-git-config"))
report=dict(schema="heptakernel.workspace-source-basis-local-workflow.v1",status="RUNNING",component=args.component,source_root=str(root),source_commit=commit,local_private_commit=True,github_actions_execution_claimed=False,workflow=ident(wf),compile_workflow=ident(cf),runner=ident(Path(__file__).resolve()),compile_steps_byte_identical_in_behavior=True,steps=[])
def save():(out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
failed=False;save()
for i,step in enumerate(jobs):
 row=dict(index=i,name=step["name"],shell_sha256=hashlib.sha256(step["run"].encode()).hexdigest());report["steps"].append(row)
 if i==0:
  assert step["name"]=="Install ordinary compiler and static ELF tools";row.update(status="PREPROVISIONED",explanation="Operator host packages already installed; original following steps capture package/tool identities.");save();continue
 if failed and not step["name"].startswith("Preserve"):
  row["status"]="NOT_RUN_AFTER_FAILURE";save();continue
 path=out/f"{i:02d}.sh";path.write_text(step["run"]);so=out/f"{i:02d}.stdout";se=out/f"{i:02d}.stderr"
 row.update(status="RUNNING",script=ident(path),started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat());save()
 print("START",args.component,i,step["name"],flush=True);start=time.monotonic()
 try:
  with so.open("xb") as sout,se.open("xb") as serr:
   result=subprocess.run(["/bin/bash","-e","-o","pipefail",str(path)],cwd=root,env=env,stdout=sout,stderr=serr,timeout=10800)
  row.update(status="PASS" if result.returncode==0 else "FAIL",returncode=result.returncode)
  if result.returncode:failed=True
 except BaseException as error:row.update(status="FAIL",error=repr(error));failed=True
 row.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),elapsed_seconds=time.monotonic()-start,stdout=ident(so),stderr=ident(se));save()
 print("FINISH",args.component,i,row["status"],row["elapsed_seconds"],flush=True)
 if row["status"]!="PASS":print(se.read_text(errors="replace")[-8000:],flush=True)
report["status"]="FAIL" if failed else "PASS";report["all_requested_workflow_run_steps_executed"]=not failed
assert ident(wf)==report["workflow"];report["final_git_status"]=git("status","--porcelain","--untracked-files=all");assert report["final_git_status"]==""
save();print(json.dumps(dict(status=report["status"],report=str(out/"report.json"),source_commit=commit)),flush=True)
sys.exit(1 if failed else 0)
