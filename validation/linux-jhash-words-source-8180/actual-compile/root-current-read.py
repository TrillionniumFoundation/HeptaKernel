from pathlib import Path
import hashlib,json,os,stat
ROOT=Path("/tmp/heptakernel-jhash-words-8180-01")
def ident(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def read(path,w=None):
 path=Path(path);s=path.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not path.is_symlink() and path.resolve()==path
 raw=path.read_bytes();a=path.lstat();assert all(getattr(s,k)==getattr(a,k) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns"))
 if w:
  assert all(ident(raw)[k]==w[k] for k in ("bytes","sha256","git_blob"))
  assert stat.S_IMODE(s.st_mode)==w["mode"]
  assert (s.st_dev,s.st_ino)==(w["device"],w["inode"])
 return raw
raw=read(ROOT/"jhash-words-compile-preflight.json");assert ident(raw)["git_blob"]=="ba303171c762dbd81c9e50ea8497674c59e7f3a6"
p=json.loads(raw);assert p["status"]=="READONLY_PREFLIGHT_PASS_SUBJECT_NOT_STARTED"
assert len(p["task_inventory_before_receipt"])==34 and len(p["recovery_parent_inventory"])==59 and len(p["qualification_inventory"])==49
for k in ("task_inventory_before_receipt","recovery_parent_inventory"):
 for w in p[k].values():read(w["path"],w)
read(p["python"]["path"],p["python"]);assert str(Path("/usr/bin/python3").resolve())==p["python"]["path"]
for root,wanted in [(ROOT,set(p["task_inventory_before_receipt"])|{"jhash-words-compile-preflight.json"}),(Path(p["charged_roots"]["complete_qualification_recovery_parent"]),set(p["recovery_parent_inventory"]))]:
 got=set()
 for x in root.rglob("*"):
  assert not x.is_symlink()
  if x.is_file():got.add(x.relative_to(root).as_posix())
  else:assert x.is_dir()
 assert got==wanted
assert not os.path.lexists(ROOT/"compile-01")
assert ident(read(ROOT/"compile_once.py"))["git_blob"]=="3c141362e49b5bad823269fd124d1082d86049e8"
assert ident(read(ROOT/"compile-request.json"))["git_blob"]=="13d54e533f44f8b4796980d0e2e579ffc1e9ba66"
physical=p["budget"]["physical_before_receipt"]+len(raw);assert physical+(10<<20)<=128<<20
s=os.statvfs(ROOT);available=s.f_bavail*s.f_frsize;assert available>=20<<20
print(json.dumps(dict(schema="heptakernel.root-jhash-words-current-read.v1",status="PASS",preflight=ident(raw),task_inputs=34,recovery_parent_files=59,qualification_files=49,python=ident(read(p["python"]["path"])),all_bytes_modes_paths_inodes=True,complete_file_sets=True,compile_output_absent=True,physical_bytes=physical,total_with_output_reserve=physical+(10<<20),available_bytes=available,subject_calls=0),sort_keys=True))
