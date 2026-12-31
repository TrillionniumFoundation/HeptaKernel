#!/usr/bin/env python3
import hashlib,json,os,pathlib,shutil,stat,sys,time
ROOT=pathlib.Path("/tmp/heptakernel-0095-poll0-desktop-native-r2")
PROVIDER=pathlib.Path("/tmp/heptakernel-0095-poll0-desktop-tools-restored-r1")
POLL=pathlib.Path("/tmp/heptakernel-0095-poll0-desktop-source-r1/worktree")
def identity(data):
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()}
def checked(data,row):
    out=identity(data)
    if any(out[k]!=row[k] for k in ("bytes","sha256","git_blob")):raise ValueError("input identity mismatch: "+row["path"])
    return out
def ordinary(path):
    path=pathlib.Path(path)
    for parent in path.parents:
        if not stat.S_ISDIR(parent.lstat().st_mode):raise ValueError("non-directory ancestor")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):raise ValueError("non-regular source")
        chunks=[]
        while True:
            chunk=os.read(fd,1048576)
            if not chunk:break
            chunks.append(chunk)
        after=os.fstat(fd)
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise ValueError("source changed while reading")
        return b"".join(chunks),stat.S_IMODE(after.st_mode)
    finally:os.close(fd)
def create(path,data,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(data);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
raw=sys.stdin.buffer.read(1048577)
if len(sys.argv)!=2 or len(raw)>1048576 or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:raise ValueError("payload pin")
spec=json.loads(raw)
if spec["schema"]!="heptakernel.poll0.native-source-materialization.v1":raise ValueError("schema")
if len(spec["baseline_files"])!=73 or len(spec["new_files"])!=5 or len(spec["qualified_files"])!=43:raise ValueError("input counts")
expected_new={"docs/native-x86-vfs-poll-zero-v1-qualification.md","tests/test_x86_vfs_poll_zero_v1_native.py","tests/test_x86_vfs_poll_zero_v1_native_contract.py","tests/x86_vfs_poll_zero_v1_native_adapter.py","tests/x86_vfs_poll_zero_v1_native_cases.py"}
if {r["path"] for r in spec["new_files"]}!=expected_new:raise ValueError("native file set")
prepared=[];seen=set()
for row in spec["baseline_files"]+spec["new_files"]:
    rel=pathlib.PurePosixPath(row["path"])
    if rel.is_absolute() or ".." in rel.parts or str(rel)!=row["path"] or row["path"] in seen:raise ValueError("source relative path")
    seen.add(row["path"])
    if "text" in row:
        data=row["text"].encode("utf-8");source_mode=None;source_path="pinned Git UTF-8 content"
    else:
        expected=(POLL if row["copy_kind"]=="source-checked-integrated-poll" else PROVIDER/"campaign/worktree")/row["path"]
        if row["copy_source"]!=str(expected):raise ValueError("copy source path")
        data,source_mode=ordinary(expected);source_path=str(expected)
    checked(data,row)
    prepared.append((row,data,source_mode,source_path))
qualified=[]
for row in spec["qualified_files"]:
    rel=pathlib.PurePosixPath(row["path"])
    if rel.is_absolute() or ".." in rel.parts:raise ValueError("qualified path")
    path=PROVIDER/"qualified-tools"/row["path"]
    data,mode=ordinary(path);actual=checked(data,row)
    if mode!=row["mode"]:raise ValueError("qualified mode")
    qualified.append({"path":str(path),"relative_path":row["path"],"mode":mode,**actual})
external=[]
for role,executable in (("python","/usr/bin/python3"),("objdump",shutil.which("objdump")),("ld",shutil.which("ld"))):
    if not executable:raise ValueError("external executable absent: "+role)
    path=pathlib.Path(executable).resolve()
    data,mode=ordinary(path)
    external.append({"path":str(path),"role":role,"mode":mode,**identity(data)})
WORK=ROOT/"worktree"
WORK.mkdir(mode=0o700)
began=time.monotonic();files=[]
for row,data,source_mode,source_path in prepared:
    target=WORK/row["path"];create(target,data,0o644)
    actual,mode=ordinary(target);checked(actual,row)
    if mode!=0o644:raise ValueError("staged mode")
    files.append({"path":row["path"],"mode":mode,**identity(actual),"source_path":source_path,"source_mode":source_mode})
create(ROOT/"materialization-payload.json",raw)
manifest={"schema":"heptakernel.poll0.native-frozen-inputs.v1","root":str(ROOT),"worktree":str(WORK),"source_files":[{k:r[k] for k in ("path","mode","bytes","sha256","git_blob")} for r in files],"qualified_files":qualified,"external_tools":external,"static_baseline_manifest":spec["static_baseline_manifest"],"native_source_manifest":spec["native_source_manifest"],"independent_source_review":spec["independent_source_review"]}
manifest_raw=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode()
create(ROOT/"input-manifest.json",manifest_raw)
report={"schema":"heptakernel.poll0.native-source-materialization-result.v1","status":"PASS","source_count":len(files),"source_bytes":sum(r["bytes"] for r in files),"qualified_count":len(qualified),"qualified_bytes":sum(r["bytes"] for r in qualified),"external_tools":external,"source_files":files,"input_manifest":identity(manifest_raw),"input_payload":identity(raw),"elapsed_seconds":time.monotonic()-began,"candidate_imports":0,"compiler_processes":0,"native_calls":0,"guest_boots":0}
report_raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
create(ROOT/"materialization-report.json",report_raw)
print(json.dumps({"status":"PASS","source_count":len(files),"source_bytes":report["source_bytes"],"qualified_count":len(qualified),"qualified_bytes":report["qualified_bytes"],"manifest":identity(manifest_raw),"report":identity(report_raw)},sort_keys=True))
