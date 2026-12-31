#!/usr/bin/env python3
import hashlib,json,os,pathlib,stat,sys,time
ROOT=pathlib.Path("/tmp/heptakernel-0095-poll0-desktop-source-r1")
def identity(data):
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()}
def assert_identity(data,row):
    got=identity(data)
    for key in ("bytes","sha256","git_blob"):
        if got[key]!=row[key]: raise ValueError("identity mismatch: "+key)
    return got
def create(path,data,mode=0o644):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    if path.read_bytes()!=data: raise ValueError("write readback mismatch")
raw=sys.stdin.buffer.read(1048577)
if len(raw)>1048576 or len(sys.argv)!=2 or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:
    raise ValueError("stdin binding mismatch")
data=json.loads(raw)
if data["schema"]!="heptakernel.poll0.desktop-source-materialization.v1": raise ValueError("schema")
if len(data["files"])!=26: raise ValueError("file count")
manifest_data=data["source_manifest"]["content"].encode("utf-8")
assert_identity(manifest_data,data["source_manifest"])
seen=set(); prepared=[]
for row in data["files"]:
    name=row["path"]; rel=pathlib.PurePosixPath(name)
    if not isinstance(name,str) or rel.is_absolute() or ".." in rel.parts or str(rel)!=name or name in seen:
        raise ValueError("invalid source path")
    seen.add(name)
    if row["mode"]!="100644": raise ValueError("source mode")
    body=row["text"].encode("utf-8");assert_identity(body,row)
    prepared.append((rel,body,row))
if sum(len(body) for _,body,_ in prepared)!=443026: raise ValueError("total source bytes")
for path in (pathlib.Path("/tmp"),ROOT):
    s=path.lstat()
    if not stat.S_ISDIR(s.st_mode) or stat.S_ISLNK(s.st_mode):raise ValueError("root directory type")
work=ROOT/"worktree"
work.mkdir(mode=0o700)
start=time.monotonic()
rows=[]
for rel,body,row in prepared:
    path=work.joinpath(*rel.parts)
    path.parent.mkdir(parents=True,exist_ok=True)
    parent=path.parent
    while parent!=work:
        if not stat.S_ISDIR(parent.lstat().st_mode):raise ValueError("source parent type")
        parent=parent.parent
    create(path,body)
    rows.append({"path":str(rel),"mode":stat.S_IMODE(path.stat().st_mode),**identity(path.read_bytes())})
create(ROOT/"materialization-payload.json",raw)
create(ROOT/"source-manifest.json",manifest_data)
report={"schema":"heptakernel.poll0.desktop-source-materialization-result.v1","status":"PASS","root":str(ROOT),"worktree":str(work),"source_manifest":{k:data["source_manifest"][k] for k in ("bytes","sha256","git_blob")},"source_history":data["source_history"],"files":rows,"file_count":len(rows),"file_bytes":sum(r["bytes"] for r in rows),"elapsed_seconds":time.monotonic()-start,"python":{"executable":sys.executable,"version":sys.version},"execution_scope":{"candidate_programs":0,"source_gates":0,"native_calls":0,"guests":0},"source_payload":identity(raw)}
out=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
create(ROOT/"source-stage-report.json",out)
print(json.dumps({"status":"PASS","report":str(ROOT/"source-stage-report.json"),"report_identity":identity(out),"files":len(rows),"bytes":sum(r["bytes"] for r in rows)},sort_keys=True))
