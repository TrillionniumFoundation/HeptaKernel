from pathlib import Path, PurePosixPath
import hashlib, json, os, tarfile, time
os.umask(0o077)
BASE=Path("/home/qq/heptakernel-2a79-20261221")
OUT=BASE/"cloexec-root-original-review-r1"
ORIGINAL=BASE/"acceptance101-r5"
PACK=BASE/"cloexec-r5-preserved-interruption"
PREFIX="validation/native-ioctl-cloexec-saved-completion-20261221"
def h(data): return hashlib.sha256(data).hexdigest()
def identity(p):
    data=p.read_bytes()
    return {"path":str(p),"bytes":len(data),"sha256":h(data)}
def entry(p, rel):
    data=p.read_bytes()
    return {"path":rel,"local":str(p),"mode":"100644","type":"blob","bytes":len(data),"sha256":h(data),"sha":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()}
expected={
 "original-interrupted-run.tar.xz":(7291332,"ad1cc62ddc3ea06a6dc69a98f836b3376c6a2b3c6f7e9947eb8f80e66ccb9254"),
 "members.json":(368374,"700e62be6d657138eb6e82e0a1b4939527c92cb17af2330bd366573d4e69d4aa"),
 "summary.json":(893,"899dde5b864fe0078a133235409e5ea0e9f0d6d2c5dcdec9da1fb70eb0611f17")}
started=time.monotonic()
try:
    for name,(size,digest) in expected.items():
        data=(PACK/name).read_bytes()
        assert len(data)==size and h(data)==digest, ("archive input changed",name)
    members=json.loads((PACK/"members.json").read_bytes())
    assert type(members) is dict and len(members)==1940
    seen=set(); total=0
    with tarfile.open(PACK/"original-interrupted-run.tar.xz","r:xz") as archive:
        for m in archive:
            assert m.isfile() and m.name not in seen, ("type or duplicate",m.name)
            name=PurePosixPath(m.name)
            assert not name.is_absolute() and ".." not in name.parts and str(name)==m.name
            assert m.name in members, ("unlisted",m.name)
            row=members[m.name]
            assert type(row["bytes"]) is int and row["bytes"]==m.size
            data=archive.extractfile(m).read()
            assert len(data)==row["bytes"] and h(data)==row["sha256"], ("member",m.name)
            current=(ORIGINAL/m.name).read_bytes()
            assert current==data, ("original drift",m.name)
            total+=len(data); seen.add(m.name)
    assert seen==set(members) and total==165385647, (len(seen),total)
    old=ORIGINAL/"results/test-disk-init-ioctl-cloexec-runtime/report.json"
    ident=identity(old)
    assert ident["bytes"]==5079877 and ident["sha256"]=="8f2edd6e94f181ea8b400e7b8bb1e4877c1f563fb1c9331b20a2a2de92925d51"
    report=json.loads(old.read_bytes())
    assert report["status"]=="FAIL"
    capture=json.loads((PACK/"summary.json").read_bytes())
    assert capture["status"]=="PRESERVED_NOT_QUALIFIED"
    result={"schema":"heptakernel.cloexec-original-capsule-root-readback.v1","status":"PASS",
      "archive":identity(PACK/"original-interrupted-run.tar.xz"),
      "member_manifest":identity(PACK/"members.json"),
      "capture_time_summary":identity(PACK/"summary.json"),
      "complete_members_reread":len(seen),"complete_original_bytes_reread":total,
      "all_members_match_exact_original_files":True,"all_original_files_unchanged":True,
      "original_failed_report":ident,"original_report_status":report["status"],
      "capture_time_summary_preserved_unchanged":True,
      "original_campaign_reclassified":False,"new_guest_boots":0,"new_syscall_executions":0,
      "new_native_calls":0,"elapsed_seconds":time.monotonic()-started}
except BaseException as exc:
    result={"schema":"heptakernel.cloexec-original-capsule-root-readback.v1","status":"FAIL","error":repr(exc),"elapsed_seconds":time.monotonic()-started}
    (OUT/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    raise
(OUT/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
entries=[entry(PACK/name,PREFIX+"/interrupted-r5/"+name) for name in expected]
entries += [entry(OUT/"verify.py",PREFIX+"/root-original-readback.py"),entry(OUT/"report.json",PREFIX+"/root-original-readback.json")]
(OUT/"publication-index.json").write_text(json.dumps({"status":"PASS","entries":entries},indent=2,sort_keys=True)+"\n")
print(json.dumps({"status":"PASS","members":len(seen),"original_bytes":total,"publication_index":str(OUT/"publication-index.json")}))
