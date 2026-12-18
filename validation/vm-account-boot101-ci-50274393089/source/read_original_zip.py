#!/usr/bin/env python3
"""One download from the already issued official file reference; ordinary ZIP data only."""
import hashlib,json,os,pathlib,resource,signal,stat,urllib.request,zipfile
ROOT=pathlib.Path(__file__).resolve().parent
MAX_FILE=64*1024*1024
MAX_ALL=128*1024*1024
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
         "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def alarm(*_): raise TimeoutError("120-second saved ZIP observation")
signal.signal(signal.SIGALRM,alarm);signal.alarm(120)
resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
resource.setrlimit(resource.RLIMIT_CPU,(120,120))
os.umask(0o077)
request=json.loads((ROOT/"download-request.json").read_bytes())
destination=ROOT/"original-artifact.zip"
assert not destination.exists()
with urllib.request.urlopen(request["url"],timeout=30) as reply, destination.open("xb") as out:
 total=0
 while True:
  block=reply.read(65536)
  if not block:break
  total+=len(block)
  assert total<=request["bytes"]<=MAX_FILE
  out.write(block)
 out.flush();os.fsync(out.fileno())
assert total==request["bytes"]
original=destination.read_bytes()
assert identity(original)["sha256"]==request["sha256"]
inventory=[];seen=set();payload=0
with zipfile.ZipFile(destination) as z:
 for entry in z.infolist():
  name=entry.filename
  path=pathlib.PurePosixPath(name)
  assert name not in seen and not name.startswith("/") and "\\" not in name and ".." not in path.parts
  seen.add(name)
  mode=entry.external_attr>>16
  assert not stat.S_ISLNK(mode) and not entry.flag_bits&1
  if entry.is_dir():continue
  assert name==path.as_posix() and 0<=entry.file_size<=MAX_FILE
  payload+=entry.file_size
  assert payload+len(original)<=MAX_ALL
  raw=z.read(entry)
  assert len(raw)==entry.file_size
  inventory.append({"path":name,**identity(raw),"zip_mode":mode,"mode":stat.S_IMODE(mode),
                    "CRC32":entry.CRC,"compressed_bytes":entry.compress_size})
assert inventory
report={"schema":"heptakernel.boot101-original-official-zip-custody.v1","status":"ALL_ZIP_BYTES_CRC_AND_MEMBERS_READ",
 "run_id":request["run_id"],"head":request["head"],"artifact_id":request["artifact_id"],"file_id":request["file_id"],
 "archive":identity(original),"members":inventory,"file_count":len(inventory),"uncompressed_member_bytes":payload,
 "target_processes_started":0}
(ROOT/"zip-inventory.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
signal.alarm(0)
print(json.dumps({k:v for k,v in report.items() if k!="members"},sort_keys=True))
print(json.dumps({"first_paths":[r["path"] for r in inventory[:15]],
                 "report_paths":[r["path"] for r in inventory if r["path"].endswith("report.json")]}))
