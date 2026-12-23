import hashlib,io,json,lzma,os,re,stat,sys,tarfile
from pathlib import Path,PurePosixPath
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
P=Path("/home/qian-qi/.heptakernel-active-6caa/linux-clocksource-limits-ci-runtime-review-r1");E=P/"evidence-r1"
assert P.resolve()==P and not E.exists()
def ident(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(p):
 a=p.lstat();assert p.resolve()==p and stat.S_ISREG(a.st_mode) and a.st_nlink==1
 raw=p.read_bytes();b=p.lstat();fields=("st_dev","st_ino","st_mode","st_nlink","st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns")
 assert tuple(getattr(a,n) for n in fields)==tuple(getattr(b,n) for n in fields)
 return raw,{"path":str(p),**ident(raw),"mode":stat.S_IMODE(a.st_mode),"stat":{n:getattr(a,n) for n in fields}}
relative=("artifact-audit-r1.py","artifact-audit-r2.py","bindings.json","reader-delta.json","reader-r1-r2-delta.json","ancestor-reader.py.txt","preparation-r1/report.json","preparation-r2/report.json","audit-r1/report.json","audit-r2/report.json","audit-r2/archive-index.json","audit-r2/original-root-reader-records.json","original-command-records.json","pack-r1.py","pack-r1-request.json")
paths={str(PurePosixPath("review")/name):P/name for name in relative}
for p in sorted((P/"audit-r2/original-reports").rglob("*")):
 if p.is_dir():continue
 paths["original-reports/"+p.relative_to(P/"audit-r2/original-reports").as_posix()]=p
job_ids=("1a2a4095ead-d253-14b95","1a2a416656a-d253-14cb7","1a2a416bc9a-d253-14cc3","1a2a4175d03-d253-14cdb","1a2a4195329-d253-14cf7","1a2a4198bfa-d253-14cfb")
J=Path("/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs")
jobs={}
for job in job_ids:
 d=J/job;assert d.resolve()==d and d.is_dir()
 names=sorted(p.name for p in d.iterdir())
 assert {"request.json","stdin.bin","stdout.log","stderr.log","exit.json","runner.py"}<=set(names)
 jobs[job]=names
 for name in names:paths["jobs/"+job+"/"+name]=d/name
 assert json.loads((d/"exit.json").read_bytes())["exit_code"]==(1 if job=="1a2a416bc9a-d253-14cc3" else 0)
original={};payload={}
for name,p in sorted(paths.items()):
 assert str(PurePosixPath(name))==name and not name.startswith("/") and ".." not in name.split("/") and ".git" not in name.split("/")
 raw,row=read(p);assert len(raw)<=32*1024*1024
 original[name]=row;payload[name]=raw
assert len(payload)<=256 and sum(map(len,payload.values()))<=64*1024*1024
patterns=(rb"(?i)X-Amz-Signature=[0-9a-f]{32,}",rb"(?i)(?:[?&]sig=)[A-Za-z0-9%+/=]{16,}",rb"(?i)X-Goog-Signature=[0-9a-f]{32,}",rb"(?i)Authorization:\s*Bearer\s+[A-Za-z0-9._-]{20,}",rb"(?:github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,})")
private=[{"path":name,"type":str(i)} for name,raw in payload.items() for i,pattern in enumerate(patterns) if re.search(pattern,raw)]
assert not private,private
report=json.loads(payload["review/audit-r2/report.json"]);assert report["status"]=="PASS_RETAINED_CI_NATIVE_ACCEPTANCE"
assert report["source_commit"]=="4f0725a24f54779911b9e52379094f8e1525ed87" and report["original_native_calls"]==report["original_saved_rechecked_calls"]==39280
assert json.loads(payload["review/audit-r1/report.json"])["status"]=="FAIL"
E.mkdir(mode=0o700)
archive=E/"raw-evidence.tar.xz"
with tarfile.open(archive,"w:xz",format=tarfile.PAX_FORMAT,preset=6) as tf:
 for name,raw in payload.items():
  ti=tarfile.TarInfo(name);ti.size=len(raw);ti.mode=original[name]["mode"];ti.uid=ti.gid=0;ti.mtime=0
  tf.addfile(ti,io.BytesIO(raw))
with tarfile.open(archive,"r:xz") as tf:
 members=tf.getmembers();assert len(members)==len(payload)
 assert [m.name for m in members]==list(payload)
 for member in members:
  assert member.isreg() and member.mode==original[member.name]["mode"]
  inp=tf.extractfile(member);assert inp is not None and inp.read()==payload[member.name]
after={name:read(p)[1] for name,p in sorted(paths.items())};assert after==original
archive_raw,archive_id=read(archive)
manifest={"schema":"heptakernel.limits-ci-independent-peer-full-capsule.v1","original_ci_commit":"4f0725a24f54779911b9e52379094f8e1525ed87","original_ci_artifact_git":"5058f9fd0e7d147f28dfd6b13658ed7d420d87f1","original_ci_publication_commit":"8713c29c223f60997f069a448c2390296a57daa0","archive":archive_id,"members":original,"member_count":len(payload),"payload_bytes":sum(map(len,payload.values())),"original_jobs":jobs,"private_transfer_job_never_read":True,"private_transport_data_found":False,"original_r1_reader_failed":True,"qualifying_reader_r2_job":"1a2a4198bfa-d253-14cfb","new_project_or_machine_execution":0}
(E/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
readback={"schema":"heptakernel.limits-ci-independent-peer-capsule-readback.v1","status":"PASS","archive":archive_id,"members":len(payload),"payload_bytes":manifest["payload_bytes"],"all_member_bytes_modes_reopened_equal":True,"all_original_bytes_modes_and_stable_stat_unchanged":True,"full_six_durable_reviewer_jobs_retained":True,"original_public_reader_all13_files_retained_as_raw_base64_record":True,"private_transfer_job_never_read":True,"new_project_or_machine_execution":0}
(E/"readback.json").write_text(json.dumps(readback,indent=2,sort_keys=True)+"\n")
print(json.dumps({"status":"PASS","archive":ident(archive_raw),"members":len(payload),"payload_bytes":manifest["payload_bytes"],"reviewer_jobs":len(jobs),"new_project_or_machine_execution":0},sort_keys=True))
