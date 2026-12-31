#!/usr/bin/env python3
import hashlib,io,json,os,pathlib,stat,sys,tarfile
ROOT=pathlib.Path("/tmp/heptakernel-0095-poll0-subviews-tools-r1")
raw=sys.stdin.buffer.read(65537)
if len(raw)>65536 or len(sys.argv)!=2 or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:raise ValueError("selection spec pin")
spec=json.loads(raw);archive=(ROOT/"additional-profile-closures.tar.xz").read_bytes()
if len(archive)!=374612 or hashlib.sha256(archive).hexdigest()!="72cfb3476bdecc789c79d59d332040d16391779535c5b380362591532ccd17f5":raise ValueError("archive identity")
rows={r["path"]:r for r in spec["members"]}
if len(rows)!=7 or not all(x.startswith("profiles/subviews/") for x in rows):raise ValueError("selected subviews set")
def identity(data):
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()}
def create(path,data,mode):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
prepared={}
with tarfile.open(fileobj=io.BytesIO(archive),mode="r:xz") as tar:
    for member in tar:
        if member.name not in rows:continue
        row=rows[member.name]
        if member.name in prepared or not member.isfile() or member.linkname or member.size!=row["bytes"] or member.mode!=row["mode"]:raise ValueError("selected member metadata")
        stream=tar.extractfile(member)
        if stream is None:raise ValueError("member stream")
        data=stream.read(row["bytes"]+1)
        if len(data)!=row["bytes"] or hashlib.sha256(data).hexdigest()!=row["sha256"]:raise ValueError("selected member digest")
        prepared[member.name]=data
if set(prepared)!=set(rows):raise ValueError("selected member completeness")
OUT=ROOT/"restored";OUT.mkdir(mode=0o700);actual=[]
for name in sorted(rows):
    relative=pathlib.PurePosixPath(name).relative_to("profiles/subviews")
    if relative.is_absolute() or ".." in relative.parts:raise ValueError("selected destination")
    target=OUT/relative;data=prepared[name];create(target,data,rows[name]["mode"])
    current=target.read_bytes()
    if current!=data or stat.S_IMODE(target.stat().st_mode)!=rows[name]["mode"]:raise ValueError("restored identity")
    actual.append({"archive_path":name,"path":str(target),"mode":rows[name]["mode"],**identity(current)})
metadata=json.loads((OUT/"report.json").read_bytes())
input_checks=[]
work=pathlib.Path("/tmp/heptakernel-0095-poll0-desktop-native-r1/worktree")
for name,digest in metadata["source_inputs"].items():
    p=pathlib.PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts:raise ValueError("qualification source name")
    target=work/name
    observed=hashlib.sha256(target.read_bytes()).hexdigest() if target.is_file() else None
    input_checks.append({"path":name,"expected_sha256":digest,"actual_sha256":observed,"matches":observed==digest})
report={"schema":"heptakernel.poll0.subviews-selected-byte-restoration.v1","status":"BYTE_RESTORE_PASS","source_archive":identity(archive),"selection_spec":identity(raw),"files":actual,"file_count":len(actual),"file_bytes":sum(r["bytes"] for r in actual),"original_report_unchanged":True,"report_status":metadata["status"],"report_schema":metadata["schema"],"source_input_comparison":input_checks,"current_source_inputs_match":all(x["matches"] for x in input_checks),"compiler_processes":0,"target_calls":0,"library_loads":0,"qualification_validator_calls":0,"old_suite_or_guest_calls":0}
out=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode();create(ROOT/"byte-restore-report.json",out,0o644)
print(json.dumps({"status":report["status"],"file_count":7,"file_bytes":report["file_bytes"],"source_inputs_match":report["current_source_inputs_match"],"report":identity(out)},sort_keys=True))
