#!/usr/bin/env python3
"""Losslessly seal existing owner/guard compile-only files. Data operations only."""
from __future__ import annotations
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import shutil
import stat
import zipfile

BASE=Path("/workspace/scratch/8180d1087e74/heptakernel-8180")
WORK=BASE/"task-owner-compile-work"
REVIEW=BASE/"task-owner-compile-seal"
RESERVE=350*1024*1024
PINS={
 "owner":("task-owner-original-compile-01","d14416ff0c043df0a1601db5f5aefe31740ab074",
          "55608ac98c8dabf015d868c257d4c6925f275a08","root-owner-source-preflight-v2.json"),
 "guard":("task-owner-guard-original-compile-01","d0db77c527923cfb31b8f00295ec622178a70084",
          "16e9aeea8fdb9ffac2d83a57390c9ab014e76d3e","root-guard-source-preflight.json")}
CHUNK=2*1024*1024

def need(ok,message):
 if not ok:raise ValueError(message)

def ident(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())

def identity(path):
 path=Path(path)
 need(path.is_file() and not path.is_symlink(),"regular input "+str(path))
 return dict(path=str(path),mode=stat.S_IMODE(path.stat().st_mode),**ident(path.read_bytes()))

def tree(root):
 return {p.relative_to(root).as_posix():identity(p) for p in sorted(root.rglob("*")) if p.is_file()}

def save(path,value):
 raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
 with path.open("xb") as f:f.write(raw)
 need(path.read_bytes()==raw,"complete JSON self-read "+str(path))
 return identity(path)

def collect(kind):
 directory,report_pin,review_pin,preflight=PINS[kind]
 root=BASE/directory
 report_raw=(root/"report.json").read_bytes();report=json.loads(report_raw)
 need(ident(report_raw)["git_blob"]==report_pin,"immutable original receipt")
 review_path=REVIEW/(kind+"-independent-review.json")
 raw_review=review_path.read_bytes();review=json.loads(raw_review)
 need(ident(raw_review)["git_blob"]==review_pin and
      review["status"]=="READONLY_SOURCE_ELF_INVENTORY_REVIEW_PASS","independent review identity")
 original=tree(root)
 need({k:v for k,v in original.items() if k!="report.json"}==report["artifact_inventory"],
      "original complete output closure")
 files={ "original/"+name:Path(row["path"]) for name,row in original.items() }
 files["support/source-preflight.json"]=WORK/preflight
 for name in ("manifest.json","static-self-review.json","assembly-receipt.json","README.md"):
  files["support/adapter-"+name]=WORK/name
 if kind=="owner":
  files["support/source-count-fix.json"]=WORK/"source-count-fix.json"
  history=WORK/"history/cba7c5ce-preflight-count"
  for path in sorted(history.rglob("*")):
   if path.is_file():files["support/history/cba7c5ce-preflight-count/"+path.relative_to(history).as_posix()]=path
 files["review/independent-review.json"]=review_path
 files["review/reviewer.py"]=REVIEW/"checks/review_owner_guard_compile_records.py"
 files["review/sealer.py"]=Path(__file__).resolve()
 files["review/reviewer.stdout"]=REVIEW/(kind+"-review-v2.stdout")
 files["review/reviewer.stderr"]=REVIEW/(kind+"-review-v2.stderr")
 # The independent review's first AST-reading failure was data-only and preserved.
 history=REVIEW/"history/independent-reader-01"
 for path in sorted(history.rglob("*")):
  if path.is_file():files["review/history/independent-reader-01/"+path.relative_to(history).as_posix()]=path
 files=dict(sorted(files.items()))
 members={}
 for name,path in files.items():
  need(not name.startswith("/") and ".." not in Path(name).parts,"safe archive name")
  members[name]=identity(path)
 return report,review,files,members

def readback_archive(raw,members,files):
 with zipfile.ZipFile(io.BytesIO(raw),"r") as archive:
  need(archive.namelist()==list(members),"full ZIP ordered member inventory")
  need(archive.testzip() is None,"ZIP CRC readback")
  for entry in archive.infolist():
   name=entry.filename
   need(entry.date_time==(1980,1,1,0,0,0),"deterministic ZIP time")
   need(((entry.external_attr>>16)&0o7777)==0o600,"nonexecutable archive member mode")
   data=archive.read(name)
   need(ident(data)=={k:members[name][k] for k in ("bytes","sha256","git_blob")},
        "complete ZIP member hash "+name)
   need(data==files[name].read_bytes(),"complete ZIP/live original bytes "+name)

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--component",choices=sorted(PINS),required=True)
 p.add_argument("--output",type=Path,required=True)
 a=p.parse_args();output=a.output.resolve()
 need(not output.exists(),"fresh seal output")
 need(shutil.disk_usage(BASE).free>=RESERVE+64*1024*1024,"retain 350 MiB plus bounded archive allowance")
 report,review,files,members=collect(a.component)
 output.mkdir(parents=True,exist_ok=False)
 receipt=output/"seal.json"
 try:
  archive_path=output/"original-files.zip"
  with zipfile.ZipFile(archive_path,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9,allowZip64=True) as archive:
   for name,path in files.items():
    raw=path.read_bytes()
    need(ident(raw)=={k:members[name][k] for k in ("bytes","sha256","git_blob")},"input changed before packing")
    info=zipfile.ZipInfo(name,(1980,1,1,0,0,0))
    info.create_system=3;info.external_attr=(stat.S_IFREG|0o600)<<16
    info.compress_type=zipfile.ZIP_DEFLATED
    archive.writestr(info,raw,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
  archive_path.chmod(0o600)
  archive_raw=archive_path.read_bytes();archive_id=ident(archive_raw)
  readback_archive(archive_raw,members,files)
  count=(len(archive_raw)+CHUNK-1)//CHUNK
  part_rows=[]
  for i in range(count):
   offset=i*CHUNK;raw=archive_raw[offset:offset+CHUNK]
   filename="archive.part-%04d.json"%i
   payload=dict(schema="heptakernel.lossless-archive-part.v1",component=a.component,
    index=i,parts=count,offset=offset,archive=archive_id,chunk=ident(raw),
    encoding="base64",data=base64.b64encode(raw).decode("ascii"))
   row=save(output/filename,payload)
   part_rows.append(dict(file=filename,index=i,offset=offset,chunk=ident(raw),
                         json_identity={k:row[k] for k in ("bytes","sha256","git_blob")}))
  transfer=dict(schema="heptakernel.task-owner-original-compile-archive.v1",
   component=a.component,archive=archive_id,format="ZIP_DEFLATED",chunks=part_rows,
   member_count=len(members),members=members,
   original_report=review["original_report"],independent_review=identity(REVIEW/(a.component+"-independent-review.json")),
   original_compile_file_count=len(report["artifact_inventory"])+1,
   raw_member_bytes=sum(r["bytes"] for r in members.values()),
   mode_policy="All archived members normalized to regular 0600; original modes and paths remain in member identities and raw receipts.",
   source_scope="Original complete compiler/tool/source snapshots, object, static link and streams; no new native execution.",
   full_report_raw_bytes_preserved=True,original_large_integer_reports_reserialized=False)
  transfer_path=output/"archive-transfer.json"
  transfer_id=save(transfer_path,transfer)
  decoded_parts=[]
  for part in part_rows:
   data=(output/part["file"]).read_bytes()
   need(ident(data)==part["json_identity"],"complete transfer-part JSON bytes")
   payload=json.loads(data);decoded=base64.b64decode(payload["data"],validate=True)
   need(payload["index"]==part["index"] and payload["offset"]==part["offset"]
        and payload["archive"]==archive_id and payload["parts"]==count
        and ident(decoded)==part["chunk"],"complete transfer-part raw chunk")
   decoded_parts.append(decoded)
  rebuilt=b"".join(decoded_parts)
  need(rebuilt==archive_raw and ident(rebuilt)==archive_id,"entire transfer ZIP reconstruction")
  readback_archive(rebuilt,members,files)
  for name,row in members.items():
   need(identity(row["path"])==row,"final archive-source identity "+name)
  for row in review["complete_rechecked_identities"].values():
   need(identity(row["path"])==row,"final complete original input/tool/artifact reread")
  original_root=BASE/PINS[a.component][0]
  need({k:v for k,v in tree(original_root).items() if k!="report.json"}==report["artifact_inventory"],
       "final complete original output inventory")
  need(tree(Path(report["views_compiler_directory"]))==report["compiler_inputs"],
       "final complete compiler-directory set")
  artifact_inventory=tree(output)
  need(shutil.disk_usage(BASE).free>=RESERVE,"350 MiB workspace reserve retained")
  result=dict(schema="heptakernel.task-owner-original-compile-seal.v1",status="PASS",
   component=a.component,original_report=review["original_report"],
   independent_review=identity(REVIEW/(a.component+"-independent-review.json")),
   sealer=identity(Path(__file__).resolve()),archive=identity(archive_path),transfer=transfer_id,
   member_count=len(members),all_zip_members_read_back_twice=True,
   all_original_full_byte_and_inventory_reads_retained=True,
   all_transfer_parts_reconstructed_full_zip=True,all_large_integer_raw_reports_unchanged=True,
   original_source_inputs=len(report["source_inputs"]),original_compiler_inputs=len(report["compiler_inputs"]),
   original_artifacts=len(report["artifact_inventory"]),original_commands=len(report["commands"]),
   original_compile_only_calls=dict(original_compiler=2,static_linker=1),
   current_sealing_calls=dict(compiler=0,linker=0,checker=0,source_model=0,subject=0,
     native_library=0,prelink=0,provider=0,guest=0,privileged=0,refs_updated=0),
   artifact_inventory=artifact_inventory,artifact_inventory_excludes=["seal.json"],
   scope="Lossless read-only preservation of already executed local compile-only evidence; no remote CI or runtime qualification.",
   full_linux_acceptance="HOLD",free_bytes_after_packing=shutil.disk_usage(BASE).free,
   minimum_reserved_free_bytes=RESERVE)
  save(receipt,result)
  need({k:v for k,v in tree(output).items() if k!="seal.json"}==artifact_inventory,
       "final complete seal artifact reread")
  print(json.dumps(dict(component=a.component,status="PASS",receipt=identity(receipt),
    archive=archive_id,transfer=transfer_id,members=len(members),parts=count,
    new_compiler_calls=0,new_linker_calls=0,new_subject_calls=0),sort_keys=True))
  return 0
 except BaseException as error:
  # An unverified PASS must not survive a failure in final readback.
  receipt.unlink(missing_ok=True)
  failure=dict(schema="heptakernel.task-owner-original-compile-seal.v1",status="FAIL",
    component=a.component,error=dict(type=type(error).__name__,message=str(error)),
    new_compiler_calls=0,new_linker_calls=0,new_subject_calls=0)
  try:save(output/"failed-seal.json",failure)
  except BaseException:pass
  raise

if __name__=="__main__":
 raise SystemExit(main())

