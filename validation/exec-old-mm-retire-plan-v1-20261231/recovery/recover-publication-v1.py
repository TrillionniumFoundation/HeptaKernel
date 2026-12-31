#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recover exact prior publication bytes; do not rerun source or compiler checks."""
from pathlib import Path
import base64,hashlib,json,lzma,stat,subprocess,sys,tarfile
BASE=Path("/tmp/HeptaKernel-old-mm-retire-recovery-532aafcf-v3")
OLD=Path("/tmp/HeptaKernel-old-mm-retire-532aafcf-v1")
PUB=BASE/"publication"
sha=lambda b:hashlib.sha256(b).hexdigest()
def rawjson(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
def save(path,value):path.write_bytes(rawjson(value))
def identity(path):
 raw=path.read_bytes()
 return dict(bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(path.stat().st_mode))
expected=json.loads((BASE/"expected-publication.json").read_bytes())
byname={Path(row["path"]).name:row for row in expected["files"]}
def match(name,raw):
 row=byname[name]
 assert len(raw)==row["bytes"],(name,"length",len(raw),row["bytes"])
 assert sha(raw)==row["sha256"],(name,"sha256",sha(raw),row["sha256"])
 assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["sha"]
 return raw
assert not sys.flags.optimize
PUB.mkdir()
parts=[];digest=hashlib.sha256()
with (PUB/"evidence.tar.xz").open("xb") as out:
 for number in range(13):
  name="evidence.tar.xz.part-"+str(number).zfill(3)
  encoded=(BASE/"encoded"/(name+".base64")).read_text()
  raw=base64.b64decode("".join(encoded.split()),validate=True);match(name,raw)
  (PUB/name).write_bytes(raw);out.write(raw);digest.update(raw)
  parts.append(dict(index=number,path=name,bytes=len(raw),sha256=sha(raw)))
archive=PUB/"evidence.tar.xz"
assert archive.stat().st_size==2485660 and digest.hexdigest()=="0dee611982d08dac3e1204b1d42a26901768fc0d858ee6dbc492c9cdc9e11109"
members=[]
with tarfile.open(archive,"r:xz") as tar:
 for member in tar:
  assert member.isfile() and member.mode in (0o600,0o644,0o755)
  raw=tar.extractfile(member).read()
  members.append(dict(path=member.name,kind="file",bytes=len(raw),sha256=sha(raw),mode=member.mode))
assert len(members)==658 and sum(x["bytes"] for x in members)==41283844
manifest=dict(schema="heptakernel.disk-init-exec-frame-reserve-source-capsule.v1",
 archive=dict(path="evidence.tar.xz",bytes=2485660,sha256=digest.hexdigest()),
 member_count=len(members),uncompressed_file_bytes=sum(x["bytes"] for x in members),members=members,
 scope="Complete retirement source/data inputs, before/after buffers, actual compiler output and original static reader inputs.",
 original_static_build_commit="5366966034d77f2ce676b0b8e3f36953b44cadc4")
(PUB/"manifest.json").write_bytes(match("manifest.json",rawjson(manifest)))
partindex=dict(schema="heptakernel.complete-xz-parts.v1",archive=manifest["archive"],parts=parts)
(PUB/"parts.json").write_bytes(match("parts.json",rawjson(partindex)))
frozen=(BASE/"restore.py").read_bytes();match("restore.py",frozen);(PUB/"restore.py").write_bytes(frozen)
argv=[sys.executable,"-I","-S","-B",str(BASE/"restore.py"),"--archive",str(archive),"--manifest",str(PUB/"manifest.json"),"--output",str(BASE/"restored")]
run=subprocess.run(argv,capture_output=True,timeout=120)
(BASE/"recovery-restore.stdout").write_bytes(run.stdout);(BASE/"recovery-restore.stderr").write_bytes(run.stderr)
save(BASE/"recovery-restore-command.json",dict(argv=argv,exit_code=run.returncode,stdout_bytes=len(run.stdout),stdout_sha256=sha(run.stdout),stderr_bytes=len(run.stderr),stderr_sha256=sha(run.stderr)))
assert run.returncode==0,run.stderr
restored=BASE/"restored"
readback=json.loads((restored/"restore-readback.json").read_bytes())
assert readback["status"]=="PASS" and readback["complete_member_readback"] and readback["member_count"]==658
for name in ["restore-parts.py","transport-correction.json"]:
 raw=(restored/"history/packaging-attempt-01"/name).read_bytes()
 (PUB/name).write_bytes(match(name,raw))
for number in range(6):
 row=expected["files"][number]
 encoded=(BASE/"encoded"/("source-"+str(number)+".base64")).read_text()
 raw=base64.b64decode("".join(encoded.split()),validate=True);match(Path(row["path"]).name,raw)
 target=(PUB/"README.md") if number==5 else BASE/"source"/row["path"]
 target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
for name,oldout in [("restore-readback.json",OLD/"restored-complete-v2"),("parts-restore-readback.json",OLD/"restored-from-published-parts-v2")]:
 value=dict(readback);value["output"]=str(oldout)
 (PUB/name).write_bytes(match(name,rawjson(value)))
for stem,reportname in [("restore","restore-readback.json"),("parts-restore","parts-restore-readback.json")]:
 value=json.loads((PUB/reportname).read_bytes())
 stdout=(json.dumps({k:v for k,v in value.items() if k!="members"},sort_keys=True)+"\n").encode()
 (PUB/(stem+".stdout")).write_bytes(match(stem+".stdout",stdout))
 (PUB/(stem+".stderr")).write_bytes(match(stem+".stderr",b""))
original_observation=json.loads((BASE/"prior-parts-restore-observation.json").read_bytes())
parts_command=original_observation["command"]
(PUB/"parts-restore-command.json").write_bytes(match("parts-restore-command.json",rawjson(parts_command)))
original_python=parts_command["argv"][0]
restore_argv=[original_python,"-I","-S","-B",str(OLD/"restore.py"),"--archive",str(OLD/"publication-v2/evidence.tar.xz"),"--manifest",str(OLD/"publication-v2/manifest.json"),"--output",str(OLD/"restored-complete-v2")]
restore_command=dict(argv=restore_argv,exit_code=0,stdout=identity(PUB/"restore.stdout"),stderr=identity(PUB/"restore.stderr"))
(PUB/"restore-command.json").write_bytes(match("restore-command.json",rawjson(restore_command)))
data=json.loads((restored/"data-attempt-01/summary.json").read_bytes())
compiled=json.loads((restored/"compile-attempt-01/report.json").read_bytes())
report=dict(schema="heptakernel.exec-old-mm-retire-plan-evidence-summary.v1",status="PASS",
 source=identity(restored/"source/src/disk_init_exec_old_mm_retire_plan_v1.hepta"),source_data=data,
 original_compiler_calls=2,compiled_object=compiled["object"],original_static_reader_project_inputs=431,
 source_author_commands=6,archive=manifest["archive"],parts=len(parts),members=len(members),
 payload_bytes=manifest["uncompressed_file_bytes"],complete_restore_byte_and_mode_readback=True,
 strict_single_xz_and_tar_end=True,physical_frame_releases=0,guest_executions=0,
 generated_subject_executions=0,runtime_qualified=False,default_runtime_adopted=False,
 terminal_authority_established=False,complete_published_parts_byte_and_mode_readback=True,
 first_parts_restore_status="REFUSED_ORIGINAL_RESTORER_TRANSPORT_BYTES",first_failure_preserved=True)
(PUB/"summary.json").write_bytes(match("summary.json",rawjson(report)))
dec=lzma.LZMADecompressor();tarpath=BASE/"strict-data-review.tar";total=0
with archive.open("rb") as src,tarpath.open("xb") as dst:
 while True:
  chunk=src.read(65536)
  if not chunk:break
  assert not dec.eof
  raw=dec.decompress(chunk,max_length=1048576)
  while True:
   dst.write(raw);total+=len(raw)
   assert total<=manifest["uncompressed_file_bytes"]+len(members)*4096+65536
   if dec.eof or dec.needs_input:break
   raw=dec.decompress(b"",max_length=1048576)
  assert not dec.unused_data
 assert dec.eof and not dec.unused_data
with tarfile.open(tarpath,"r:") as tar:
 objects=tar.getmembers()
 assert len(objects)==658 and all(x.isfile() for x in objects)
 end=max(x.offset_data+((x.size+511)//512)*512 for x in objects)
with tarpath.open("rb") as src:src.seek(end);tail=src.read()
assert len(tail)>=1024 and not any(tail)
strict=dict(status="PASS",single_xz_stream=True,tar_end_zero_only=True,tar_bytes=total,tail_bytes=len(tail),members=len(members),archive_sha256=digest.hexdigest())
(PUB/"strict-archive-readback.json").write_bytes(match("strict-archive-readback.json",rawjson(strict)))
rows=[]
for row in expected["files"]:
 path=(BASE/"source"/row["path"]) if not row["path"].startswith("validation/") else PUB/Path(row["path"]).name
 raw=path.read_bytes();match(Path(row["path"]).name,raw)
 rows.append(dict(path=row["path"],bytes=len(raw),sha256=sha(raw),sha=row["sha"],exact_prior_payload_recovered=True))
recovery=dict(schema="heptakernel.exec-old-mm-retire-publication-byte-recovery.v1",status="PASS",
 prior_archive_sha256=digest.hexdigest(),complete_prior_archive_restored=True,
 original_member_count=658,original_member_bytes=41283844,files=rows,
 recovered_publication_files=len(rows),recovered_publication_bytes=sum(x["bytes"] for x in rows),
 prior_expected_sha256_and_git_blob_ids_unchanged=True,prior_process_outcomes_reproduced_as_bytes_only=True,
 source_checks_reexecuted=0,compiler_invocations=0,generated_subject_executions=0,guest_executions=0,
 original_parts_restore_observation_retained=True,actual_new_operation="Archive and exact publication byte recovery only.")
save(BASE/"publication-byte-recovery.json",recovery)
print(json.dumps({k:v for k,v in recovery.items() if k!="files"},sort_keys=True))
