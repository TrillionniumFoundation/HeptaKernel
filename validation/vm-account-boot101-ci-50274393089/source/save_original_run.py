#!/usr/bin/env python3
"""Read all original ZIP/TAR bytes and materialize only the 175 original run files."""
import gzip,hashlib,io,json,os,pathlib,resource,signal,stat,tarfile,zlib,zipfile
ROOT=pathlib.Path(__file__).resolve().parent
BASE="__w/_temp/heptakernel-vm-account-boot101-build/"
LIMIT=64*1024*1024
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
  "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def triple(row):return {k:row[k] for k in ("bytes","sha256","git_blob")}
def alarm(*_):raise TimeoutError("120-second original data custody")
signal.signal(signal.SIGALRM,alarm);signal.alarm(120)
resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
os.umask(0o077)
archive=(ROOT/"original-artifact.zip").read_bytes()
assert len(archive)==21209048 and identity(archive)["sha256"]=="eb148e7070c2ea72a5f6677d292b317009cdee875e9ae4ec1866968e10d48b89"
z=zipfile.ZipFile(io.BytesIO(archive))
nested=[]
for manifest_path in [n for n in z.namelist() if n.startswith(BASE) and n.endswith(".manifest.json")]:
 m=json.loads(z.read(manifest_path));assert m["schema"]=="heptakernel.vm-account-boot101-selected-original-archive.v1"
 ap=manifest_path[:-len(".manifest.json")]+".tar.gz";raw=z.read(ap)
 assert identity(raw)==m["archive"]
 d=zlib.decompressobj(31);tar=d.decompress(raw,LIMIT+1)
 assert len(tar)<=LIMIT and d.eof and not d.unconsumed_tail and not d.unused_data
 assert identity(tar)==m["decompressed"]
 seen=set();members={}
 with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as t:
  for entry in t:
   assert entry.isfile() and entry.name not in seen and entry.name in m["members"]
   assert entry.name==pathlib.PurePosixPath(entry.name).as_posix() and not entry.name.startswith("/") and ".." not in pathlib.PurePosixPath(entry.name).parts
   seen.add(entry.name);payload=t.extractfile(entry).read(LIMIT+1)
   wanted=m["members"][entry.name]
   assert identity(payload)==triple(wanted) and entry.mode==wanted["mode"]
   zp=BASE+("packet/" if manifest_path==BASE+"evidence.manifest.json" else "run/")+entry.name
   assert z.read(zp)==payload,(manifest_path,entry.name,zp)
   assert stat.S_IMODE(z.getinfo(zp).external_attr>>16)==entry.mode
   members[entry.name]=wanted
 assert seen==set(m["members"])
 nested.append({"manifest_path":manifest_path,"manifest":identity(z.read(manifest_path)),
                "archive_path":ap,"archive":identity(raw),"decompressed":identity(tar),
                "all_members_equal_raw_ZIP":True,"members":members})
saved=ROOT/"saved"
assert not saved.exists()
saved.mkdir(mode=0o700)
run=[]
for entry in z.infolist():
 if not entry.filename.startswith(BASE+"run/") or entry.is_dir():continue
 name=entry.filename[len(BASE):]
 mode=stat.S_IMODE(entry.external_attr>>16)
 assert mode in (0o600,0o500,0o700)
 data=z.read(entry);assert len(data)<=LIMIT
 target=saved/name;target.parent.mkdir(parents=True,exist_ok=True)
 with target.open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
 target.chmod(mode)
 assert target.read_bytes()==data and stat.S_IMODE(target.lstat().st_mode)==mode
 run.append({"path":name,**identity(data),"mode":mode,"source_zip_path":entry.filename})
assert len(run)==175
report=json.loads((saved/"run/report.json").read_bytes())
assert report["schema"]=="heptakernel.vm-account-boot101-build.v1" and report["status"]=="BOOT101_ASSEMBLY_LINK_AND_WHOLE_BYTES_PREPARED"
assert report["CI_run_id"]=="50274393089" and report["source_commit"]=="4939a0371fe7395458fe2385d8fee8f73277adbd"
assert z.read(BASE+"packet/report.json")== (saved/"run/report.json").read_bytes()
custody={"schema":"heptakernel.boot101-official-175-saved-custody.v1","status":"COMPLETE_ORIGINAL_DATA_CUSTODY",
 "original_run_id":50274393089,"original_head":report["source_commit"],"artifact_id":17220293209,
 "original_archive":identity(archive),"zip_files":197,"original_run_files":run,
 "original_run_count":175,"run_payload_bytes":sum(x["bytes"] for x in run),
 "saved_root":str(saved),"nested_archives":nested,
 "original_report":identity((saved/"run/report.json").read_bytes()),
 "saved_data_only":True,"new_target_processes":0,"guest_runtime_or_external_stack_qualified":False}
raw=(json.dumps(custody,sort_keys=True,indent=2)+"\n").encode()
(ROOT/"saved-175-custody.json").write_bytes(raw)
signal.alarm(0)
print(json.dumps({"custody":identity(raw),"saved_root":str(saved),"files":len(run),
 "nested":len(nested),"original_report":custody["original_report"],
 "key_files":[r for r in run if r["path"].startswith("run/products/") or r["path"].endswith("bindings.json") or r["path"].endswith("binding.json")],
 "new_target_processes":0},sort_keys=True))
