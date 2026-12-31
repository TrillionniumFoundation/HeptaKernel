#!/usr/bin/env python3
"""Materialize a fresh timeconv linker-profile input closure without candidate execution."""
import hashlib,json,os,stat,time,traceback
from pathlib import Path,PurePosixPath
ROOT=Path("/tmp/heptakernel-0095-timeconv-native-profile-r2")
OLD=Path("/tmp/heptakernel-0095-timeconv-cloud-r2")
REPLACEMENTS={"tests/linux_timeconv_v1_native_reference.py":ROOT/"preparation/reference.py","tests/test_linux_timeconv_v1_native_reference.py":ROOT/"preparation/contracts.py"}
def digest(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path,expected):
 if path.resolve(strict=True)!=path:raise ValueError("Indirect input")
 st=path.lstat()
 if not stat.S_ISREG(st.st_mode):raise ValueError("Non-regular input")
 with path.open("rb") as f:
  a=os.fstat(f.fileno());raw=f.read();b=os.fstat(f.fileno())
 stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_mode)
 if not stamp(st)==stamp(a)==stamp(b)==stamp(path.lstat()):raise ValueError("Unstable input")
 actual=digest(raw)
 if any(actual[k]!=v for k,v in expected.items() if k in actual):raise ValueError("Input byte identity")
 if "mode" in expected and stat.S_IMODE(st.st_mode)!=expected["mode"]:raise ValueError("Input mode")
 return raw
def safe(name):
 p=PurePosixPath(name)
 if p.is_absolute() or p.as_posix()!=name or any(x in ("",".","..") or x.startswith(".hepta-") for x in p.parts):raise ValueError("Unsafe path")
 return p
def write(path,raw,row):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 path.chmod(row["mode"]);read(path,row)
out=ROOT/"input-materialization";out.mkdir(exist_ok=False)
report={"schema":"heptakernel.timeconv-native-profile-input-materialization.v1","status":"RUNNING","root":str(ROOT),"previous_root":str(OLD),"files":[],"new_tests":0,"new_compilers":0,"new_targets":0,"new_decoders":0,"new_guests":0}
began=time.monotonic_ns()
try:
 old=json.loads(read(OLD/"input-manifest.json",{"sha256":"b6fe63c5303a58e6a28dc7d64b8e906d4c6cbf7cc92fbfd8c03697afe0f5254a"}))
 new=json.loads(read(ROOT/"input-manifest.json",{"sha256":"6794a44b1c6959a7a03dd5b38cb16f99012191237e515d79e4cf1f1f557be059"}))
 if old["qualified_files"]!=new["qualified_files"] or old["external_tools"]!=new["external_tools"]:raise ValueError("Tool identities changed")
 for group,folder,count in (("source_files","worktree",157),("qualified_files","qualified-tools",43)):
  before={x["path"]:x for x in old[group]}
  if len(before)!=count or len(new[group])!=count or set(before)!={x["path"] for x in new[group]}:raise ValueError("Inventory changed")
  (ROOT/folder).mkdir(exist_ok=False)
  for row in new[group]:
   name=row["path"];relative=safe(name);raw=read(OLD/folder/relative,before[name])
   if folder=="worktree" and name in REPLACEMENTS:raw=read(REPLACEMENTS[name],row)
   if any(digest(raw)[k]!=row[k] for k in ("bytes","sha256","git_blob")):raise ValueError("New source identity")
   write(ROOT/folder/relative,raw,row)
   report["files"].append({"path":folder+"/"+name,"mode":row["mode"],**digest(raw)})
 capture={"bytes":5273,"sha256":"e1186b4782b5d421cc782197f82c59dcec8eed3cd5c6be6038b9651bdbfa9909","git_blob":"0afed1dadaf0fade7bffe9ce0e602c200b5863e6","mode":420}
 write(ROOT/"capture-command.py",read(OLD/"capture-command.py",capture),capture)
 report.update(status="PASS",source_files=157,source_bytes=sum(x["bytes"] for x in new["source_files"]),qualified_files=43,qualified_bytes=sum(x["bytes"] for x in new["qualified_files"]),changed_sources=sorted(REPLACEMENTS),previous_source_tree_unchanged=True,compiler_tool_identities_unchanged=True)
except BaseException as error:
 report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["elapsed_ns"]=time.monotonic_ns()-began
 raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
 with (out/"report.json").open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 (out/"report.json").chmod(0o600)
 print(json.dumps({k:v for k,v in report.items() if k!="files"},sort_keys=True),flush=True)
