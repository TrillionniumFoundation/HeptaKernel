from pathlib import Path
import hashlib,io,json,lzma,os,stat,tarfile,time,traceback
base=Path("/home/qq/heptakernel-work-01986b2a9987/production-config-recovery-v1")
source_archive=base/"production-runtime101-rebuild-v2-evidence.tar.xz"
source_manifest=base/"production-runtime101-rebuild-v2-delivery/manifest.json"
out=base/"production-runtime101-rebuild-v2-deduplicated-v1";out.mkdir(mode=0o700)
blobs=out/"blobs";blobs.mkdir(mode=0o700)
archive=base/"production-runtime101-rebuild-v2-deduplicated-v1.tar.xz"
assert not archive.exists()
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve()
 h=hashlib.sha256();length=0
 with path.open("rb") as stream:
  while raw:=stream.read(1024*1024):h.update(raw);length+=len(raw)
 return dict(path=str(path),bytes=length,sha256=h.hexdigest())
def write_json(path,value):
 path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
source_archive_id=identity(source_archive)
source_manifest_id=identity(source_manifest)
assert source_archive_id["sha256"]=="c83729eb1ad607d34496c24a7fc2c3f769bde50ed325163397611acfdde4faa8"
assert source_manifest_id["sha256"]=="d9ac7392b566485943f59207f555392b7e2e0346ecae58aa4a481a49b3a60f3d"
raw_manifest=source_manifest.read_bytes();manifest=json.loads(raw_manifest)
rows=manifest["entries"]
assert manifest["schema"]=="heptakernel.runtime101-fresh-build-capsule.v1"
assert manifest["status"]=="PACKAGED" and len(rows)==22316
assert sum(row["bytes"] for row in rows.values())==732346614
seen=set();unique={}
report=dict(schema="heptakernel.runtime101-deduplicated-packaging.v1",status="RUNNING",
 original_archive=source_archive_id,original_manifest=source_manifest_id,
 logical_members=len(rows),logical_file_bytes=732346614,output=str(out),started_unix_ns=time.time_ns(),
 new_hia_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0)
write_json(out/"packaging-report.json",report)
try:
 with tarfile.open(source_archive,"r|xz") as stream:
  for member in stream:
   assert member.isfile() and not member.linkname
   assert member.name in rows and member.name not in seen,member.name
   row=rows[member.name];seen.add(member.name)
   assert member.size==row["bytes"] and member.mode==row["mode"]
   raw=stream.extractfile(member).read()
   digest=sha(raw)
   assert len(raw)==row["bytes"] and digest==row["sha256"]
   target=blobs/digest
   if digest in unique:
    assert unique[digest]["bytes"]==len(raw) and target.read_bytes()==raw
   else:
    target.write_bytes(raw);target.chmod(0o600)
    unique[digest]=dict(bytes=len(raw),sha256=digest)
 assert seen==set(rows) and len(unique)==1000
 unique_bytes=sum(row["bytes"] for row in unique.values())
 assert unique_bytes==301893646
 (out/"source-manifest.json").write_bytes(raw_manifest)
 capsule=dict(schema="heptakernel.lossless-content-capsule.v1",
  source_manifest=dict(member="source-manifest.json",bytes=len(raw_manifest),sha256=sha(raw_manifest)),
  original_archive=source_archive_id,logical_members=len(rows),logical_file_bytes=732346614,
  unique_payloads=len(unique),unique_payload_bytes=unique_bytes,
  original_file_modes_preserved=True,original_report_bytes_and_absolute_paths_preserved=True,
  blobs={digest:dict(bytes=row["bytes"]) for digest,row in sorted(unique.items())})
 write_json(out/"capsule.json",capsule)
 report.update(status="COMPRESSING",unique_payloads=len(unique),unique_payload_bytes=unique_bytes,
  duplicate_file_bytes=732346614-unique_bytes,
  xz=dict(check="CRC64",preset=9,dict_size=134217728,unique_blob_order="sha256"))
 write_json(out/"packaging-report.json",report)
 print(json.dumps({key:report[key] for key in ("status","logical_members","unique_payloads","unique_payload_bytes","duplicate_file_bytes")},sort_keys=True),flush=True)
 def add_file(stream,name,path):
  raw=path.read_bytes()
  info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o600
  info.uid=info.gid=0;info.uname=info.gname="";info.mtime=0
  stream.addfile(info,io.BytesIO(raw))
 with lzma.LZMAFile(archive,"wb",format=lzma.FORMAT_XZ,check=lzma.CHECK_CRC64,
       filters=[dict(id=lzma.FILTER_LZMA2,preset=9,dict_size=134217728)]) as compressed:
  with tarfile.open(fileobj=compressed,mode="w",format=tarfile.PAX_FORMAT) as stream:
   add_file(stream,"capsule.json",out/"capsule.json")
   add_file(stream,"source-manifest.json",out/"source-manifest.json")
   for digest in sorted(unique):
    assert identity(blobs/digest)["sha256"]==digest
    add_file(stream,"blobs/"+digest,blobs/digest)
 expected={"capsule.json":identity(out/"capsule.json"),"source-manifest.json":identity(out/"source-manifest.json")}
 expected.update({"blobs/"+digest:dict(bytes=row["bytes"],sha256=digest) for digest,row in unique.items()})
 actual=set()
 with tarfile.open(archive,"r|xz") as stream:
  for member in stream:
   assert member.name in expected and member.name not in actual and member.isfile() and not member.linkname
   actual.add(member.name);wanted=expected[member.name]
   assert member.size==wanted["bytes"]
   raw=stream.extractfile(member).read()
   assert len(raw)==wanted["bytes"] and sha(raw)==wanted["sha256"]
 assert actual==set(expected)
 assert identity(source_archive)==source_archive_id and identity(source_manifest)==source_manifest_id
 archive_id=identity(archive);parts=[]
 with archive.open("rb") as stream:
  for index,raw in enumerate(iter(lambda:stream.read(900000),b"")):
   target=out/("capsule.part-"+str(index).zfill(3));target.write_bytes(raw)
   parts.append(identity(target))
 joined=hashlib.sha256();length=0
 for row in parts:
  raw=Path(row["path"]).read_bytes();assert sha(raw)==row["sha256"] and len(raw)==row["bytes"]
  joined.update(raw);length+=len(raw)
 assert joined.hexdigest()==archive_id["sha256"] and length==archive_id["bytes"]
 report.update(status="PACKAGED",archive=archive_id,archive_members=len(actual),parts=parts,
  part_bytes=900000,all_original_logical_members_and_new_blobs_reread=True,
  original_archive_preserved=True,actual_logical_restoration_pending=True,
  original_archive_container_bytes_reconstruction_claimed=False,
  finished_unix_ns=time.time_ns())
 write_json(out/"packaging-report.json",report)
 index=dict(schema="heptakernel.lossless-content-capsule-index.v1",status="PACKAGED",
  archive=archive_id,capsule_manifest=identity(out/"capsule.json"),
  original_manifest=source_manifest_id,original_archive=source_archive_id,
  logical_members=len(rows),logical_file_bytes=732346614,
  unique_payloads=len(unique),unique_payload_bytes=unique_bytes,
  parts=parts,part_bytes=900000,packaging_report=identity(out/"packaging-report.json"))
 write_json(out/"index.json",index)
 print(json.dumps(dict(status="PACKAGED",archive=archive_id,index=identity(out/"index.json"),
  packaging_report=identity(out/"packaging-report.json"),parts=len(parts),logical_members=len(rows),
  unique_payloads=len(unique),unique_payload_bytes=unique_bytes,
  seconds=(report["finished_unix_ns"]-report["started_unix_ns"])/1e9),sort_keys=True),flush=True)
except BaseException as error:
 report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc(),finished_unix_ns=time.time_ns())
 write_json(out/"packaging-report.json",report);raise
