import gzip,hashlib,io,json,os,pathlib,stat,tarfile,zlib
BASE=pathlib.Path("/workspace/scratch/f5e805a347a4")
SOURCE=BASE/"HeptaKernel-draft/validation/default-task-domain-vm-request-model-d8df6751"
OUT=SOURCE/"delivery"
OUT.mkdir(exist_ok=False)
ARCHIVE=pathlib.Path("/tmp/heptakernel-request-model-d8df6751-complete.tar.xz")
assert not ARCHIVE.exists()
def ident(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def write(path,value):
 path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
report=json.loads((SOURCE/"results/report.json").read_bytes())
command=json.loads((SOURCE/"command.json").read_bytes())
assert report["status"]=="MODEL_ONLY_PASS" and command["returncode"]==0
assert report["completed_rows"]==report["completed_explicit_predictions"]==4600
assert report["journal_replay"]["journal_events"]==9200
inventory=json.loads((SOURCE/"results/payload-inventory.json").read_bytes())
for key,row in inventory.items():
 packed=(SOURCE/"results"/row["path"]).read_bytes()
 assert ident(packed)==row["compressed"]
 raw=zlib.decompress(packed)
 assert ident(raw)==row["raw"] and hashlib.sha256(raw).hexdigest()==key
lifetimes=set();retired=set();nonargument=0;nonargument_lifetimes=0;observed_events=0
with (SOURCE/"results/journal.jsonl").open("rb") as stream:
 for line in stream:
  event=json.loads(line);observed_events+=1
  if event["stage"]=="before":
   row=event["row"];lifetimes.add(row["lifetime"])
   extra=set(row["release_after"])-set(row["root_ids"])
   nonargument+=len(extra);nonargument_lifetimes+=bool(extra)
   for key in row["release_after"]:
    assert key not in retired;retired.add(key)
assert (len(lifetimes),len(retired),nonargument,nonargument_lifetimes,observed_events)==(4152,12504,48,32,9200)
lifetime=dict(status="PASS",completed_lifetimes=len(lifetimes),retired_ids=len(retired),
 nonargument_root_retirements=nonargument,lifetimes_with_nonargument_retirements=nonargument_lifetimes,
 journal_events=observed_events,new_model_predictions=0,new_native_calls=0)
write(OUT/"lifetime-readback.json",lifetime)
selected={p.relative_to(SOURCE).as_posix():p for p in SOURCE.rglob("*") if p.is_file() and OUT not in p.parents}
for name in ("request-model-source-pins.json","request-model-source-syntax.json"):
 selected["root/"+name]=BASE/"root-transfer"/name
selected["root/lifetime-readback.json"]=OUT/"lifetime-readback.json"
manifest={}
for name,p in sorted(selected.items()):
 assert p.is_file() and not p.is_symlink()
 manifest[name]=dict(**ident(p.read_bytes()),mode=stat.S_IMODE(p.stat().st_mode))
document=dict(schema="heptakernel.request-model-complete-archive.v1",files_count=len(manifest),
 payload_bytes=sum(x["bytes"] for x in manifest.values()),files=manifest,
 all_case_rows_and_complete_before_after_payloads=True,model_only=True,native_subject_calls=0,guest_entries=0)
manifest_raw=(json.dumps(document,indent=2,sort_keys=True)+"\n").encode()
with tarfile.open(ARCHIVE,"w:xz",preset=3) as tar:
 info=tarfile.TarInfo("complete-manifest.json");info.size=len(manifest_raw);info.mode=0o644;info.mtime=0
 tar.addfile(info,io.BytesIO(manifest_raw))
 for name,p in sorted(selected.items()):
  info=tar.gettarinfo(str(p),arcname=name);info.uid=info.gid=0;info.uname=info.gname="";info.mtime=0
  with p.open("rb") as stream:tar.addfile(info,stream)
seen=set()
with tarfile.open(ARCHIVE,"r:xz") as tar:
 for member in tar:
  assert member.isfile()
  raw=tar.extractfile(member).read()
  if member.name=="complete-manifest.json":assert raw==manifest_raw;continue
  assert member.name not in seen and member.name in selected
  seen.add(member.name)
  assert raw==selected[member.name].read_bytes() and member.mode==manifest[member.name]["mode"]
assert seen==set(selected)
with (OUT/"complete-manifest.json.gz").open("wb") as raw:
 with gzip.GzipFile(filename="",mode="wb",fileobj=raw,mtime=0) as stream:stream.write(manifest_raw)
assert gzip.decompress((OUT/"complete-manifest.json.gz").read_bytes())==manifest_raw
parts=OUT/"parts";parts.mkdir()
rows=[]
with ARCHIVE.open("rb") as stream:
 while True:
  raw=stream.read(524288)
  if not raw:break
  n=len(rows);path=parts/("complete.part-%04d.bin"%n);path.write_bytes(raw)
  assert path.read_bytes()==raw
  rows.append(dict(path=path.relative_to(OUT).as_posix(),index=n,**ident(raw)))
archive_id=ident(ARCHIVE.read_bytes())
with ARCHIVE.open("rb") as stream:
 for row in rows:assert stream.read(row["bytes"])==(OUT/row["path"]).read_bytes()
 assert stream.read(1)==b""
index=dict(schema="heptakernel.request-model-archive-parts.v1",archive=archive_id,parts=rows,
 part_count=len(rows),ordered_full_byte_reassembly_verified=True,archive_members=len(manifest)+1,
 complete_payload_bytes=document["payload_bytes"],complete_manifest=ident(manifest_raw))
write(parts/"index.json",index)
copies={"model-report.json":SOURCE/"results/report.json","command.json":SOURCE/"command.json",
 "stdout.txt":SOURCE/"stdout.txt","stderr.txt":SOURCE/"stderr.txt",
 "source-pins.json":BASE/"root-transfer/request-model-source-pins.json",
 "source-syntax.json":BASE/"root-transfer/request-model-source-syntax.json"}
for name,p in copies.items():
 raw=p.read_bytes();(OUT/name).write_bytes(raw);assert (OUT/name).read_bytes()==raw
files=[dict(path=p.relative_to(OUT).as_posix(),local_path=str(p),**ident(p.read_bytes())) for p in sorted(OUT.rglob("*")) if p.is_file()]
write(BASE/"root-transfer/request-model-complete-delivery.json",dict(
 schema="heptakernel.request-model-delivery.v1",files=files,file_count=len(files),
 total_bytes=sum(x["bytes"] for x in files),archive=index,lifetime_readback=lifetime))
print(json.dumps(dict(status="PASS",file_count=len(files),total_bytes=sum(x["bytes"] for x in files),
 archive_bytes=archive_id["bytes"],archive_sha256=archive_id["sha256"],archive_members=len(manifest)+1,
 payload_bytes=document["payload_bytes"],part_count=len(rows),lifetime_readback=lifetime,
 model_elapsed_seconds=report["elapsed_seconds"],peak_rss=report["peak_rss"]),indent=2))
