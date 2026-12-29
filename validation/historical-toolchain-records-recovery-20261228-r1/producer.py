#!/usr/bin/env python3
"""Read back frozen historical records into a new evidence-only directory."""
import hashlib,json,stat,tarfile
from pathlib import Path
BASE=Path("/home/qq/heptakernel-b6dee9659703")
ARCHIVE=BASE/"bsearch-words-v1/repo/validation/native-linux-bsearch-words-v1-20261228/evidence.tar.xz"
ARCHIVE_SHA="337415664e0c9b6003502bc64eabe7b0582530fe2fc0c32bbb78aa4cfd7e108d"
OUT=BASE/"historical-toolchain-records-recovery-r1"
ITEMS={
 "profiles/disjoint/report.json":("disjoint-report.json",140601,"1141a18ed1230d2eaff0789c39849236bbb40e1774f1ed4e54230563004959a2"),
 "profiles/disjoint/candidate/candidate-seed.hepta":("candidate-seed.hepta",579027,"607476d702901ebc6498886afa8a3ebbcb8dee56fd4c7f5380b3727d504a9cce"),
 "profiles/disjoint/candidate/candidate-self.hepta":("candidate-self.hepta",579037,"71bb6645ba616342b3c11e69f50a89a9e01ecb7fb6ef2a42053d4af47323ab53"),
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def strict(raw):
 def pairs(values):
  result={}
  for key,value in values:
   if key in result:raise ValueError("Duplicate JSON key")
   result[key]=value
  return result
 return json.loads(raw,object_pairs_hook=pairs)
def snapshot(path):
 try:s=path.lstat()
 except FileNotFoundError:return dict(path=str(path),exists=False)
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise ValueError("Nonordinary historical input")
 raw=path.read_bytes();after=path.lstat()
 before=(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
 if before!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise ValueError("Concurrent change")
 return dict(path=str(path),exists=True,bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(s.st_mode),
             dev=s.st_dev,inode=s.st_ino,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns)
raw=ARCHIVE.read_bytes()
if sha(raw)!=ARCHIVE_SHA:raise ValueError("Frozen archive differs")
with tarfile.open(ARCHIVE,"r:xz") as archive:
 manifest=strict(archive.extractfile("manifest.json").read())
 paths=[Path(name) for name in manifest["files"] if Path(name).is_relative_to(BASE/"toolchains-v2")]
 before={str(path):snapshot(path) for path in paths}
 expected={};payloads={}
 for relative,(filename,size,digest) in ITEMS.items():
  original=BASE/"toolchains-v2"/relative;row=manifest["files"][str(original)]
  if row["bytes"]!=size or row["sha256"]!=digest or row["object"]!="objects/"+digest:raise ValueError("Historical catalog identity differs")
  member=archive.getmember(row["object"])
  if member.type!=tarfile.REGTYPE or member.size!=size:raise ValueError("Invalid historical payload")
  payload=archive.extractfile(member).read()
  if len(payload)!=size or sha(payload)!=digest or git(payload)!=row["git_blob"]:raise ValueError("Historical raw bytes differ")
  expected[relative]=dict(original_path=str(original),destination=str(OUT/"records"/filename),**row)
  payloads[filename]=payload
 for name,item in before.items():
  if item["exists"]:
   row=manifest["files"][name]
   if item["bytes"]!=row["bytes"] or item["sha256"]!=row["sha256"]:raise ValueError("Existing input differs; never overwrite")
OUT.mkdir(exist_ok=False);(OUT/"records").mkdir()
for filename,payload in payloads.items():
 path=OUT/"records"/filename
 with path.open("xb") as stream:stream.write(payload)
 if path.read_bytes()!=payload:raise ValueError("Historical copy readback differs")
after={str(path):snapshot(path) for path in paths}
if before!=after:raise ValueError("Historical shared input changed during readback")
receipt=dict(schema="heptakernel.historical-toolchain-records-recovery.v1",
 status="HISTORICAL_RECORDS_COPIED_SHARED_TOOLCHAIN_UNCHANGED",
 archive=dict(path=str(ARCHIVE),bytes=len(raw),sha256=ARCHIVE_SHA),
 producer=snapshot(Path(__file__).resolve()),records=expected,
 shared_before=before,shared_after=after,existing_original_bytes_unchanged=True,
 shared_toolchain_restored=False,compiler_calls=0,native_calls=0,guest_calls=0,
 source_execution=False,platform_stop_preserved=True,
 purpose="Preserve exact already-qualified historical records. The stopped mutator task remains stopped.",
 attribution="The current filesystem cannot establish which actor or operation removed the three records.")
encoded=(json.dumps(receipt,indent=2,sort_keys=True)+"\n").encode()
with (OUT/"receipt.json").open("xb") as stream:stream.write(encoded)
print(json.dumps(dict(status=receipt["status"],record_count=len(expected),receipt=str(OUT/"receipt.json"),bytes=len(encoded),sha256=sha(encoded),compiler_calls=0,native_calls=0,shared_toolchain_restored=False),sort_keys=True))
