#!/usr/bin/python3
import hashlib,json,os,stat,sys
from pathlib import Path
ROOT=Path("/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1")
WORK=ROOT/"worktree"
MANIFEST_SHA="0495eb5396c74cd09a94d9a54a533336f3c4eb575bd9eb48fce28ae00c2487db"
BASELINE_SHA="2bb44493241706cc1021c281e13cbd28641986fa950953e356d2adceed7736d4"
def sha(b):return hashlib.sha256(b).hexdigest()
def identity(p):
    b=p.read_bytes();s=p.stat()
    return {"bytes":len(b),"sha256":sha(b),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest(),"mode":stat.S_IMODE(s.st_mode)}
def create(p,b,mode=0o644):
    p.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(b);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
def main():
    raw=sys.stdin.buffer.read(1048577)
    if len(raw)>1048576:raise ValueError("stdin bound")
    spec=json.loads(raw);mb=spec["manifest"].encode()
    if sha(mb)!=MANIFEST_SHA or sha((ROOT/"baseline-freeze.json").read_bytes())!=BASELINE_SHA:raise ValueError("frozen manifest")
    m=json.loads(mb);expected={r["path"]:r for r in m["source_files"]}
    if len(expected)!=122 or len(spec["new_sources"])!=5:raise ValueError("source count")
    for row in spec["new_sources"]:
        p=WORK/row["path"];b=row["content"].encode()
        if row["path"] not in expected or not p.is_relative_to(WORK) or ".." in p.parts:raise ValueError("source path")
        if len(b)!=row["bytes"] or sha(b)!=row["sha256"]:raise ValueError("new source bytes")
        create(p,b,row["mode"])
    rows=[]
    for row in m["source_files"]+m["qualified_files"]+m["external_tools"]:
        p=Path(row["path"]);p=p if p.is_absolute() else WORK/p;a=identity(p)
        if any(a[k]!=row[k] for k in ("bytes","sha256","git_blob","mode")):raise ValueError("frozen identity:"+str(p))
        rows.append({"path":str(p),**a})
    create(ROOT/"input-manifest.json",mb)
    report={"schema":"heptakernel.poll-zero-dispatch-complete-input-materialization.v1","status":"PASS",
            "source_files":122,"source_bytes":3246539,"new_sources":5,"qualified_files":50,
            "manifest_sha256":MANIFEST_SHA,"inputs":rows,"compilers":0,"targets":0,
            "candidate_imports":0,"library_loads":0,"guests":0}
    create(ROOT/"complete-materialization-report.json",(json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
    print(json.dumps({"status":"PASS","source_files":122,"source_bytes":3246539,"qualified_files":50}))
if __name__=="__main__":main()
