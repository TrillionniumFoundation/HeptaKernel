#!/usr/bin/python3
"""Copy exact context support bytes; never import project code."""
import hashlib, json, os, stat, sys
from pathlib import Path
BASE=Path("/tmp/heptakernel-0095-poll0-dispatch-context-r1")
ROOT=BASE/"worktree"
COPIES={
 "diagnostic":"/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/stack-diagnostic-r1/report.json",
 "runtime104_extract":"/tmp/heptakernel-0095-runtime104-stack-readonly-r1/exact-stack-and-binding-extract.json"}
def need(ok,message):
    if ok is not True:raise ValueError(message)
def strict(raw):
    def pairs(items):
        out={}
        for key,value in items:
            need(key not in out,"Duplicate JSON member");out[key]=value
        return out
    return json.loads(raw,object_pairs_hook=pairs,
        parse_constant=lambda x:(_ for _ in ()).throw(ValueError("Nonfinite JSON")))
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
      "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def parents(path):
    need(path.is_absolute() and path==path.resolve(strict=False),"Canonical absolute path required")
    need(not any(x.startswith(".hepta-") for x in path.parts),"Ordinary paths only")
    for parent in list(path.parents)[:-1]:
        need(stat.S_ISDIR(os.lstat(parent).st_mode),"Real directory parent required")
def read(path):
    p=Path(path);parents(p);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode),"Regular file required")
        chunks=[]
        while True:
            b=os.read(fd,1048576)
            if not b:break
            chunks.append(b)
        after=os.fstat(fd)
    finally:os.close(fd)
    key=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    need(key(before)==key(after)==key(os.lstat(p)),"Input changed during read")
    raw=b"".join(chunks);return raw,dict(identity(raw),path=str(p),mode=stat.S_IMODE(before.st_mode))
def verify(raw,pin):
    actual=identity(raw)
    for k in ("bytes","sha256","git_blob"):
        if k in pin:need(actual[k]==pin[k],"Pinned "+k+" differs")
    return actual
def publish(path,raw,mode):
    need(path.is_relative_to(BASE),"Write escaped fresh context root")
    path.parent.mkdir(parents=True,exist_ok=True);parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,"wb",closefd=False) as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
    finally:os.close(fd)
    returned,row=read(path)
    need(returned==raw and row["mode"]==mode,"Full output readback differs")
    return row
need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"Use -I -S -B")
payload=strict(sys.stdin.buffer.read(1048577))
manifest_raw=payload["manifest_text"].encode("utf-8")
verify(manifest_raw,{"bytes":377431,"sha256":"2b4444656e75c8d988c2a0b2e26feb7b066f77714a1fd0ecb0fb68f6800a1d8e"})
manifest=strict(manifest_raw)
need(manifest["root"]==str(ROOT),"Fixed support root differs")
need(len(payload["support_files"])==len(manifest["support_files"])==4,"Four support files required")
files=[]
for supplied,pin in zip(payload["support_files"],manifest["support_files"]):
    need({k:v for k,v in supplied.items() if k!="content"}==pin,"Support descriptor differs")
    relative=Path(pin["path"])
    need(not relative.is_absolute() and all(x not in ("..",".") for x in relative.parts),"Invalid support path")
    raw=supplied["content"].encode("utf-8");verify(raw,pin)
    need(pin["mode"]==0o644,"Fixed support mode differs")
    files.append((ROOT/relative,raw,pin["mode"]))
need(len({str(x[0]) for x in files})==4,"Duplicate support path")
frozen={}
failed_pin=manifest["fixed_evidence"]["failed_build"]
failed_raw,failed_row=read(failed_pin["path"]);verify(failed_raw,failed_pin)
frozen[failed_row["path"]]=failed_row
old=strict(failed_raw)
need(old["status"]=="FAIL","Original failed build changed")
need(old["source_inputs"]==manifest["original_sources"],"Original source inventory differs")
need(old["output_files"]==manifest["original_artifact_inventory"],"Original artifact inventory differs")
python_raw,python_row=read(Path(sys.executable).resolve());verify(python_raw,manifest["original_interpreter"])
need(python_row["path"]==manifest["original_interpreter"]["path"],"Fixed interpreter path differs")
frozen[python_row["path"]]=python_row
need(len(payload["copy_inputs"])==2,"Two ordinary evidence copies required")
for entry in payload["copy_inputs"]:
    role=entry["role"];need(role in COPIES and entry["source"]==COPIES[role],"Copy source not selected")
    pin=manifest["fixed_evidence"][role]
    need({k:v for k,v in entry.items() if k not in ("role","source")}==pin,"Evidence descriptor differs")
    raw,row=read(entry["source"]);verify(raw,pin);frozen[row["path"]]=row
    destination=Path(pin["path"])
    need(destination.parent==BASE/"inputs" and pin["mode"]==0o644,"Evidence destination differs")
    files.append((destination,raw,pin["mode"]))
need({x["role"] for x in payload["copy_inputs"]}==set(COPIES),"Missing evidence role")
need(not BASE.exists() and not BASE.is_symlink(),"Fresh context root required")
BASE.mkdir(mode=0o700)
report={"schema":"heptakernel.context-support-materialization.v1","status":"RUNNING",
 "root":str(ROOT),"input_manifest":identity(manifest_raw),"inputs_before":frozen,
 "controller":read(Path(__file__).resolve())[1],"python":python_row,"published":[]}
def save_report():
    raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    tmp=BASE/"materialization-report.json.next"
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    finally:os.close(fd)
    os.replace(tmp,BASE/"materialization-report.json")
save_report()
try:
    report["published"].append(publish(BASE/"input-manifest.json",manifest_raw,0o644))
    for path,raw,mode in files:report["published"].append(publish(path,raw,mode))
    after={}
    for path,row in frozen.items():
        _,after[path]=read(path);need(after[path]==row,"Original selected input changed")
    report["inputs_after"]=after
    report["support_file_count"]=4
    report["support_bytes"]=sum(x["bytes"] for x in manifest["support_files"])
    report["candidate_modules_imported"]=sorted(x for x in sys.modules if x.startswith(("x86_vfs_","test_x86_","hia_")))
    need(not report["candidate_modules_imported"],"Candidate import during byte materialization")
    report["status"]="PASS"
except BaseException as error:
    report["status"]="FAIL";report["error"]=repr(error);raise
finally:save_report()
print(json.dumps({"status":report["status"],"support_files":4,"evidence_copies":2,
 "report":str(BASE/"materialization-report.json")},sort_keys=True))
