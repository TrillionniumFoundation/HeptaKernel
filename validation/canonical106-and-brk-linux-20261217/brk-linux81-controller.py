import hashlib,json,subprocess,sys,time
from pathlib import Path
P=json.loads(sys.stdin.buffer.read());A=Path("/data/heptakernel-284970-build/brk-exact-git-5acb631-73")
EV=A/"execution81";EV.mkdir();assert (A/"output77/brk-coordinator-ci/report.json").is_file();assert not (A/"output77/brk-coordinator-linux81").exists()
(EV/"driver.py").write_text(P["driver"]);(EV/"brk_coordinator_linux.mk").write_text(P["makefile"]);(EV/"controller-input.json").write_text(json.dumps(P,sort_keys=True)+"\n")
def ident(path):
 raw=Path(path).read_bytes();return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
row=dict(argv=P["argv"],cwd=str(A/"source"),timeout_seconds=1700,exit_code=None,started_ns=time.time_ns(),driver=ident(EV/"driver.py"))
(EV/"outer-command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
try:
 with (EV/"driver.stdout").open("xb") as out,(EV/"driver.stderr").open("xb") as err:
  done=subprocess.run(P["argv"],cwd=A/"source",stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=1700)
 row["exit_code"]=done.returncode
finally:
 row.update(ended_ns=time.time_ns(),stdout=ident(EV/"driver.stdout"),stderr=ident(EV/"driver.stderr"))
 (EV/"outer-status.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
 print(json.dumps(row,sort_keys=True),flush=True)
sys.exit(row["exit_code"] if row["exit_code"] is not None else 1)
