import hashlib,json,subprocess,sys,time
from pathlib import Path
D=Path("/data/heptakernel-284970-build/native106-3d282b5fc6ba");C=D/"evidence/qualification-preparation82"
P=json.loads(sys.stdin.buffer.read());C.mkdir()
for name,content in P["files"].items():
 assert "/" not in name and name not in (".","..")
 with (C/name).open("x") as f:f.write(content)
backing=D/"matrix-build82";backing.mkdir()
for name in ("disk-init-runtime","nonblock-pinned-linux","linux-ofd-nonblock-reference105","pinned-linux-shmem-cloexec","linux-owned-cloexec-reference"):
 (backing/name).mkdir()
def ident(path):
 raw=Path(path).read_bytes();return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
row=dict(argv=P["argv"],cwd=str(D),started_ns=time.time_ns(),exit_code=None,timeout_seconds=240)
(C/"outer-command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
try:
 with (C/"stdout").open("xb") as out,(C/"stderr").open("xb") as err:
  r=subprocess.run(P["argv"],cwd=D,stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=240)
 row["exit_code"]=r.returncode
finally:
 row.update(ended_ns=time.time_ns(),stdout=ident(C/"stdout"),stderr=ident(C/"stderr"))
 (C/"outer-status.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
 print(json.dumps(row,sort_keys=True),flush=True)
sys.exit(row["exit_code"] if row["exit_code"] is not None else 1)
