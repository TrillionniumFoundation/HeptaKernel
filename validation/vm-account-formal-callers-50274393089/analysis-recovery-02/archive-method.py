#!/usr/bin/env python3
"""Preserve the completed analysis-only recovery; no subject or proof call."""
import gzip,hashlib,io,json,os,resource,signal,stat,tarfile
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-boot101-callers-50274393089-01")
TASK=ROOT/"task"
SOURCES=ROOT/"sources"
RECOVERY=TASK/"analysis-recovery-02"
OUT=RECOVERY/"archive-export"
MAX=128*1024*1024
FILE=64*1024*1024
resource.setrlimit(resource.RLIMIT_AS,(2*1024*1024*1024,)*2)
resource.setrlimit(resource.RLIMIT_FSIZE,(FILE,)*2)
signal.alarm(60)
os.umask(0o077)
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p):
 assert p.resolve(strict=True)==p and not p.is_symlink()
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_size<=FILE
 b=p.read_bytes();t=p.lstat()
 assert all(getattr(s,k)==getattr(t,k) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns"))
 assert len(b)==s.st_size
 return b,stat.S_IMODE(s.st_mode)
plan_raw=(RECOVERY/"plan.json").read_bytes()
assert identity(plan_raw)["git_blob"]=="648f2e7a5d202f3caba3e1877a34a6f5e0c1cd0d"
assert identity((RECOVERY/"entry.py").read_bytes())["git_blob"]=="cba243448e37573eeee760066cca3a388597eb7e"
p=json.loads(plan_raw)
assert p["original_run"]==50274393089
system_after={}
for name,pin in p["system_files"].items():
 b,mode=read(Path(name));assert {**identity(b),"mode":mode}==pin;system_after[name]=pin
assert not Path("/etc/ld.so.preload").exists()
result=json.loads((RECOVERY/"execution/result.json").read_bytes())
assert result["process_started"] and result["exit_code"] is not None and result["worker_group_absent"]
def charge(extra=0):
 paths=set(p["system_files"])
 for root in p["roots"].values():
  for q in Path(root).rglob("*"):
   assert not q.is_symlink()
   if q.is_file():paths.add(str(q))
 total=0
 for q in map(Path,paths):
  s=q.lstat();assert stat.S_ISREG(s.st_mode) and 0<=s.st_size<=FILE
  total+=s.st_size
 assert total+extra<=MAX
 return {"files":len(paths),"bytes":total,"pending_bytes":extra,"maximum_bytes":MAX}
entries=[]
for path in sorted(RECOVERY.rglob("*")):
 assert not path.is_symlink()
 if not path.is_file() or path.is_relative_to(OUT):continue
 raw,mode=read(path)
 entries.append({"name":"analysis-recovery-02/"+path.relative_to(RECOVERY).as_posix(),"path":str(path),"mode":mode,**identity(raw)})
source_readback={}
new_source_ids={"e1ca70c40782e6165c36bc30f052de900b57b550","b4c03e65e957c35f212c963ac3d57d30b3de3ffc","36980809115238ed9b14f9f36eb13cb9db733b46"}
for row in p["checkout_sources"]:
 path=SOURCES/row["path"];raw,mode=read(path)
 assert {**identity(raw),"mode":mode}=={k:row[k] for k in ("bytes","sha256","git_blob","mode")}
 source_readback[row["path"]]={**identity(raw),"mode":mode}
 if row["git_blob"] in new_source_ids:
  entries.append({"name":"sources/"+row["path"],"path":str(path),"mode":mode,**identity(raw)})
assert len(source_readback)==44 and sum(row["git_blob"] in new_source_ids for row in entries)==3
assert len(entries)<=256 and len({v["name"] for v in entries})==len(entries)
observation_readback={}
for name,row in p["observation_payloads"].items():
 raw,mode=read(TASK/"observation"/row["path"])
 assert {**identity(raw),"mode":mode}=={k:row[k] for k in ("bytes","sha256","git_blob","mode")}
 observation_readback[name]={**identity(raw),"mode":mode}
original={}
for name,pin in p["original175"].items():
 q=Path(p["roots"]["setup"])/name;b,mode=read(q)
 assert {**identity(b),"mode":mode}==pin
 original[name]=pin
assert len(original)==175
OUT.mkdir(mode=0o700)
groups=[]
for off in range(0,len(entries),64):
 rows=entries[off:off+64];tar=io.BytesIO()
 with tarfile.open(fileobj=tar,mode="w",format=tarfile.USTAR_FORMAT) as archive:
  for row in rows:
   b,mode=read(Path(row["path"]));assert identity(b)=={k:row[k] for k in ("bytes","sha256","git_blob")} and mode==row["mode"]
   member=tarfile.TarInfo(row["name"]);member.size=len(b);member.mode=mode;member.uid=member.gid=0;member.mtime=0
   archive.addfile(member,io.BytesIO(b))
 unpacked=tar.getvalue();assert len(unpacked)<=FILE
 packed=gzip.compress(unpacked,mtime=0);assert len(packed)<=FILE
 name="originals-"+str(off//64).zfill(2)+".tar.gz"
 charge(len(packed))
 with (OUT/name).open("xb") as stream:stream.write(packed);stream.flush();os.fsync(stream.fileno())
 actual,mode=read(OUT/name);assert actual==packed and mode==0o600 and gzip.decompress(actual)==unpacked
 with tarfile.open(fileobj=io.BytesIO(unpacked),mode="r:") as archive:
  members=archive.getmembers();assert len(members)==len(rows)
  for member,row in zip(members,rows):
   assert member.isfile() and member.name==row["name"] and member.mode==row["mode"] and member.uid==member.gid==member.mtime==0
   b=archive.extractfile(member).read();assert identity(b)=={k:row[k] for k in ("bytes","sha256","git_blob")}
 groups.append({"path":name,"compressed":identity(packed),"uncompressed_TAR":identity(unpacked),"members":rows})
for row in entries:
 b,mode=read(Path(row["path"]));assert {**identity(b),"mode":mode}=={k:row[k] for k in ("bytes","sha256","git_blob","mode")}
manifest={"schema":"heptakernel.boot101-callers-analysis-recovery-complete-output-archive.v1",
 "status":"COMPLETE_SAVED_ORIGINALS_ARCHIVED","original_session_status":result["status"],
 "groups":groups,"member_count":len(entries),"member_bytes":sum(v["bytes"] for v in entries),
 "original175_retained_in_place":original,"original175_official_ZIP_custody_ready":"ba7e5362d161afe42428c1b97a633e29b863299e",
 "original175_ZIP_parts_manifest":"7739fc693fbd5ca234efc1b03d9aac73d74b7a19",
 "no_recompression_or_mutation_of_original_input_files":True,"no_original_file_deleted":True,
 "new_subjects_or_proofs":0,"actual15_runtime_terminal_readback":system_after,
 "terminal_readback_scope":"Separate saved-data custody after completed analysis-only recovery; the earlier parent FAIL and successful original observation remain unchanged.",
 "prior_failed_attempt_ready":"710616874898bafbdf8220d830001a7f5653cd95",
 "all44_source_readback":source_readback,"original_four_payloads_reused_unchanged":observation_readback,
 "budget_before_manifest":charge()}
b=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode();charge(len(b))
with (OUT/"manifest.json").open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
assert read(OUT/"manifest.json")[0]==b
print(json.dumps({"status":manifest["status"],"original_session_status":result["status"],"manifest":identity(b),
 "groups":[{"path":v["path"],**v["compressed"]} for v in groups],"members":len(entries),"whole_post_archive_budget":charge()},sort_keys=True))
