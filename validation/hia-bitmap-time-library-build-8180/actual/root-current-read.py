from pathlib import Path
import hashlib,json,os,stat
R=Path("/tmp/heptakernel-hia-bitmap-time-library-8180-01")
def ident(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def read(path,w=None):
 p=Path(path);s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and p.resolve()==p
 raw=p.read_bytes();a=p.lstat();assert all(getattr(s,k)==getattr(a,k) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns"))
 if w:
  assert all(ident(raw)[k]==w[k] for k in ("bytes","sha256","git_blob") if k in w),(str(p),"bytes")
  if "mode" in w:assert stat.S_IMODE(s.st_mode)==w["mode"]
  if "device" in w:assert (s.st_dev,s.st_ino)==(w["device"],w["inode"])
  if "mtime_ns" in w:assert s.st_mtime_ns==w["mtime_ns"] and s.st_ctime_ns==w["ctime_ns"]
 return raw,s.st_blocks*512
raw,_=read(R/"preflight-report.json",dict(git_blob="dd4f04bb83fe49869d3b53f65617ed70395f3f39"));p=json.loads(raw)
assert p["status"]=="SOURCE_AST_FULL_PHYSICAL_AND_FIVE_TOOL_PREFLIGHT_PASS" and len(p["inputs"])==35
for w in p["inputs"]+p["tools_after"]:
 read(w["path"],w)
 if "requested_path" in w:assert str(Path(w["requested_path"]).resolve(strict=True))==w["path"]
want={w["path"] for w in p["inputs"]}|{str(R/"preflight-report.json")}
files=set();dirs={str(R)}
for x in R.rglob("*"):
 assert not x.is_symlink()
 if x.is_dir():dirs.add(str(x))
 else:assert x.is_file();files.add(str(x))
assert files==want and dirs=={w["path"] for w in p["directories"]}
for w in p["directories"]:assert stat.S_IMODE(Path(w["path"]).lstat().st_mode)==w["mode"]
for x in p["fresh_output_paths"]:assert not os.path.lexists(x)
qroot=Path("/tmp/heptakernel-qualification-recovered-8180-01")
qr,_=read(qroot/"reference.json",dict(git_blob="d8bca4e384197d3a846089f73918de9a10b160aa"));q=json.loads(qr);assert len(q["files"])==49
for w in q["files"]:read(qroot/"original49"/w["path"],w)
actualq={x.relative_to(qroot/"original49").as_posix() for x in (qroot/"original49").rglob("*") if x.is_file()}
assert actualq=={w["path"] for w in q["files"]}
read(R/"current-execution-request.json",dict(git_blob="fa3eaeff0c7e6b1a0e20c2343a7426bdfd97a705"))
read(R/"fixture_once.py",dict(git_blob="9cabf4da7a480e137d6734f66dd1b3563dbfc35b"))
s=os.statvfs(R);available=s.f_bavail*s.f_frsize;assert available>=p["physical_budget"]["required_available_bytes"] and s.f_favail>=256
print(json.dumps(dict(schema="heptakernel.root-bitmap-time-live-read.v1",status="PASS",preflight=ident(raw),input_files=35,report_retained=True,tools=5,qualification_files=49,whole_bytes_modes_paths_inodes_and_input_times=True,exact_file_and_directory_sets=True,both_outputs_absent=True,available_bytes=available,required_available_bytes=p["physical_budget"]["required_available_bytes"],subject_calls=0),sort_keys=True))
