#!/usr/bin/env python3
"""One fixed600-second supervisor; no retry and no linker/native/guest."""
import hashlib,json,os,signal,subprocess,sys,time
from pathlib import Path
BASE=Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-01")
CHECKOUT=BASE/"checkout"
COMPILER=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary")
PREPARATION=Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-integration-source-01")
TRANSPORT=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/transport/original-toolchain.tar.gz")
ARGV=["/usr/bin/python3","-I","-S","-B",str(CHECKOUT/"tools/build_pmm_bitmap_weight_kernel.py"),"--compiler-dir",str(COMPILER),"--output",str(CHECKOUT/"build/pmm-bitmap-weight-kernel")]
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def save(name,obj):
 p=BASE/name
 with p.open("x") as f:json.dump(obj,f,indent=2,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
 p.chmod(0o600)
def inputs():
 payload=json.loads((PREPARATION/"prepare-inputs.json").read_bytes())
 rows=[]
 for row in payload["files"]:
  p=CHECKOUT/row["path"];assert p.resolve()==p and not p.is_symlink()
  got=identity(p.read_bytes());assert got=={k:row[k] for k in ("bytes","sha256","git_blob")}
  rows.append({"path":str(p),**got})
 prior=payload["compiler_directory"]
 assert prior["root"]==str(COMPILER)
 assert sorted(str(p.relative_to(COMPILER)) for p in COMPILER.rglob("*") if p.is_file())==sorted(r["path"] for r in prior["files"])
 for row in prior["files"]:
  p=COMPILER/row["path"];assert p.resolve()==p and not p.is_symlink()
  got=identity(p.read_bytes());assert got=={k:row[k] for k in ("bytes","sha256","git_blob")}
  rows.append({"path":str(p),**got})
 return rows
def charge():
 paths={TRANSPORT,Path(sys.executable).resolve()}
 for root in [BASE,COMPILER,PREPARATION]:
  for p in root.rglob("*"):
   assert not p.is_symlink()
   if p.is_file():paths.add(p)
 rows=[{"path":str(p),"bytes":p.stat().st_size} for p in sorted(paths)]
 assert all(r["bytes"]<=64<<20 for r in rows)
 total=sum(r["bytes"] for r in rows);assert total+(8<<20)<=128<<20
 return {"physical_bytes":total,"reserved_bytes":8<<20,"maximum_total_bytes":128<<20,"files":rows}
os.umask(0o077)
assert not (BASE/"launch.json").exists() and not (CHECKOUT/"build/pmm-bitmap-weight-kernel").exists()
before=inputs()
start={"schema":"heptakernel.pmm-weight-named-compile-supervision.v1","argv":ARGV,"cwd":str(CHECKOUT),"environment":{"PATH":"/usr/bin:/bin","LC_ALL":"C"},"timeout_seconds":600,"source":identity(Path(__file__).read_bytes()),"python":identity(Path(sys.executable).resolve().read_bytes()),"inputs":before,"budget":charge()}
save("launch.json",start)
out=BASE/"outer.stdout";err=BASE/"outer.stderr"
began=time.monotonic();timed_out=False;supervision_error=None
with out.open("xb") as so,err.open("xb") as se:
 p=subprocess.Popen(ARGV,cwd=CHECKOUT,env=start["environment"],stdout=so,stderr=se,start_new_session=True)
 try:
  save("started.json",{"pid":p.pid,"pgid":p.pid,"argv":ARGV})
  p.wait(timeout=600)
 except BaseException as exc:
  timed_out=isinstance(exc,subprocess.TimeoutExpired);supervision_error=repr(exc)
  try:os.killpg(p.pid,signal.SIGKILL)
  except ProcessLookupError:pass
  p.wait(timeout=10)
def group_absent():
 try:os.killpg(p.pid,0)
 except ProcessLookupError:return True
 return False
closed=group_absent()
if not closed:
 try:os.killpg(p.pid,signal.SIGKILL)
 except ProcessLookupError:pass
 limit=time.monotonic()+5
 while not group_absent() and time.monotonic()<limit:time.sleep(.01)
 closed=group_absent()
after=inputs()
terminal={"schema":"heptakernel.pmm-weight-named-compile-supervision.v1","exit_code":p.returncode,"timed_out":timed_out,"supervision_error":supervision_error,"seconds":round(time.monotonic()-began,6),"group_absent":closed,"inputs_unchanged":after==before,"stdout":identity(out.read_bytes()),"stderr":identity(err.read_bytes()),"budget":charge()}
save("terminal.json",terminal)
print(json.dumps(terminal,sort_keys=True))
sys.exit(0 if p.returncode==0 and supervision_error is None and not timed_out and closed and after==before else 1)
