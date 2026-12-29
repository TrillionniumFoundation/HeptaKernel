#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,os,subprocess,sys,time
TASK=Path("/home/qq/heptakernel-b6dee9659703");ROOT=TASK/"repo"
OUT=TASK/"path-stat-root-current103-boot-v2-r1"
RUN=TASK/"path-stat-root-current103-r1"
OUT.mkdir(exist_ok=False);(OUT/"logs").mkdir()
def identity(p):
 p=Path(p).resolve();b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def write(p,v):
 p=Path(p);t=p.with_name(p.name+".new");t.write_text(json.dumps(v,sort_keys=True,indent=2)+"\n");t.replace(p)
r=dict(schema="heptakernel.current103-boot-v2-acquisition.v1",status="RUNNING",output=str(OUT),
 driver=identity(__file__),python=identity(sys.executable),make=identity("/usr/bin/make"),
 previous_failure=identity(RUN/"boot-controls/report.json"),
 previous_child=identity(RUN/"boot-controls/controls/report.json"),
 image_report=identity(RUN/"image/link-report.json"),transport_report=identity(RUN/"transport/report.json"),
 stages=[],guest_executions=0,native_owner_calls=0,default_runtime_integrated=False,full_linux_acceptance="HOLD")
def save():write(OUT/"report.json",r)
def stage(name,args):
 row=dict(name=name,argv=list(map(str,args)),status="RUNNING",started_unix=time.time())
 r["stages"].append(row);save();print("START",name,flush=True)
 try:
  with (OUT/"logs"/(name+".stdout")).open("wb") as a,(OUT/"logs"/(name+".stderr")).open("wb") as b:
   p=subprocess.run(row["argv"],cwd=ROOT,env=os.environ.copy(),stdout=a,stderr=b,timeout=1800)
  row.update(exit_code=p.returncode,status="PASS" if p.returncode==0 else "FAIL")
  if p.returncode:raise RuntimeError(name+" exited "+str(p.returncode))
 finally:
  for stream in ("stdout","stderr"):row[stream]=identity(OUT/"logs"/(name+"."+stream))
  save();print(row["status"],name,flush=True)
try:
 stage("derive",[sys.executable,"-I","-S","-B",ROOT/"tools/author_disk_init_path_stat_root_current_boot_stack_v2.py","--write"])
 mk=["/usr/bin/make","-f","tools/disk_init_path_stat_root_current_boot_stack_v2.mk","PYTHON="+str(Path(sys.executable).resolve())]
 stage("public-source",mk+["test-disk-init-path-stat-root-current-boot-stack-v2-source"])
 stage("public-build",mk+["test-disk-init-path-stat-root-current-boot-stack-v2",
  "PATH_STAT_ROOT_CURRENT_IMAGE_REPORT="+str(RUN/"image/link-report.json"),
  "PATH_STAT_ROOT_CURRENT_TRANSPORT_REPORT="+str(RUN/"transport/report.json"),
  "PATH_STAT_ROOT_BOOT_V2_OUTPUT="+str(OUT/"cohort")])
 stage("public-replay",mk+["verify-disk-init-path-stat-root-current-boot-stack-v2",
  "PATH_STAT_ROOT_BOOT_V2_SAVED_REPORT="+str(OUT/"cohort/report.json")])
 r.update(status="PASS",cohort_report=identity(OUT/"cohort/report.json"))
except BaseException as error:
 r.update(status="FAIL",error=repr(error));raise
finally:save()
