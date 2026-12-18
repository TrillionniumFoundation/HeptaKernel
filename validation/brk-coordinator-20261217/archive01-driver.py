import gzip,hashlib,io,json,os,stat,tarfile,time,traceback
from pathlib import Path
TASK=Path("/data/heptakernel-284970-build/brk-coordinator-evidence-01");ROOTS=[Path(x) for x in ["/data/heptakernel-284970-build/brk-coordinator-native-03","/data/heptakernel-284970-build/brk-coordinator-native-04","/data/heptakernel-284970-build/brk-coordinator-native-05","/data/heptakernel-284970-build/brk-coordinator-host-01","/data/heptakernel-284970-build/brk-coordinator-host-02","/data/heptakernel-284970-build/brk-coordinator-host-03","/data/heptakernel-284970-build/brk-coordinator-host-04","/data/heptakernel-284970-build/brk-coordinator-guest-01","/data/heptakernel-284970-build/brk-coordinator-guest-02","/data/heptakernel-284970-build/brk-coordinator-guest-03","/data/heptakernel-284970-build/brk-coordinator-stack-analysis-01","/data/heptakernel-284970-build/brk-coordinator-stack-analysis-02"]]
TASK.mkdir(parents=True,exist_ok=False)
def identity(path):
 p=Path(path).resolve();raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
report=dict(schema="heptakernel.brk-coordinator-evidence-archive.v1",status="FAIL",started_ns=time.time_ns(),scope="Only newly authorized isolated brk jobs; no old exec/archive inputs",native_or_guest_execution=False)
try:
 files=[]
 for root in ROOTS:
  assert root.is_dir()
  for directory,dirs,names in os.walk(root,followlinks=False):
   dirs[:]=[n for n in dirs if n not in ("source","tmp")]
   for name in names:
    path=Path(directory)/name;mode=path.lstat().st_mode
    assert stat.S_ISREG(mode) and not path.is_symlink(),str(path)
    files.append(path)
 assert files and len(files)==len(set(files))
 index={str(p):identity(p) for p in sorted(files)}
 save(TASK/"index.json",dict(schema="heptakernel.brk-coordinator-content-archive-index.v1",roots=list(map(str,ROOTS)),excluded_directory_names=["source","tmp"],files=index))
 archive=TASK/"artifacts.tar.gz";seen=set();rawbytes=0
 with archive.open("wb") as destination:
  with gzip.GzipFile(fileobj=destination,mode="wb",mtime=0) as compressed:
   with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.PAX_FORMAT) as tar:
    for name,row in index.items():
     raw=Path(name).read_bytes();assert len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["sha256"]
     rawbytes+=len(raw)
     if row["sha256"] in seen:continue
     seen.add(row["sha256"]);member=tarfile.TarInfo("objects/"+row["sha256"]);member.size=len(raw);member.mode=0o444;member.mtime=0
     tar.addfile(member,io.BytesIO(raw))
    raw=(TASK/"index.json").read_bytes();member=tarfile.TarInfo("index.json");member.size=len(raw);member.mode=0o444;member.mtime=0;tar.addfile(member,io.BytesIO(raw))
 observed={}
 with tarfile.open(archive,"r:gz") as tar:
  for member in tar:
   raw=tar.extractfile(member).read()
   if member.name=="index.json":assert raw==(TASK/"index.json").read_bytes();continue
   assert member.name.startswith("objects/") and member.name[8:]==hashlib.sha256(raw).hexdigest()
   assert member.name[8:] not in observed;observed[member.name[8:]]=len(raw)
 assert set(observed)==seen
 for name,row in index.items():
  assert observed[row["sha256"]]==row["bytes"] and identity(name)==row
 report.update(status="PASS",archive=identity(archive),index=identity(TASK/"index.json"),files=len(index),unique_objects=len(seen),input_bytes=rawbytes,all_original_bytes_read_back_unchanged=True,archive_all_members_verified=True)
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["ended_ns"]=time.time_ns();save(TASK/"report.json",report);print(json.dumps(report,sort_keys=True),flush=True)
