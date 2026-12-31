#!/usr/bin/python3
"""Create the declared ordinary ppoll source inputs; do not import or execute them."""
import hashlib, json, os, stat, sys
from pathlib import Path, PurePosixPath

def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}

def create(path,b):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    try:
        os.fchmod(fd,0o644)
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(b);f.flush();os.fsync(f.fileno())
    finally:
        os.close(fd)

def main():
    raw=sys.stdin.buffer.read(1048577)
    if len(raw)>1048576:raise ValueError("stdin exceeds source bound")
    spec=json.loads(raw);root=Path(spec["root"]);worktree=Path(spec["worktree"])
    if str(root)!="/tmp/heptakernel-0095-ppoll0-desktop-source-r1" or worktree!=root/"worktree":
        raise ValueError("fixed ordinary destination")
    rows=[];names=set()
    for row in spec["files"]:
        p=PurePosixPath(row["path"])
        if p.is_absolute() or ".." in p.parts or any(x.startswith(".") for x in p.parts) or str(p) in names:
            raise ValueError("source path")
        b=row["content"].encode("utf-8");ids=identity(b)
        if any(ids[k]!=row[k] for k in ids) or row["mode"]!="100644":raise ValueError("source identity")
        rows.append((row,b));names.add(str(p))
    if len(rows)!=40 or sum(len(b) for _,b in rows)!=733541:raise ValueError("frozen input count")
    root.mkdir(mode=0o755)
    for row,b in rows:
        p=worktree/row["path"];create(p,b)
        if identity(p.read_bytes())!=identity(b) or stat.S_IMODE(p.stat().st_mode)!=0o644:raise ValueError("source readback")
    report={"schema":"heptakernel.ppoll-zero-source-materialization.v1","status":"PASS","root":str(root),
            "worktree":str(worktree),"files":len(rows),"bytes":sum(len(b) for _,b in rows),
            "source_manifest":spec["source_manifest"],"source_history":spec["source_history"],
            "inputs":[{k:v for k,v in row.items() if k!="content"} for row,b in rows],
            "input_request_sha256":hashlib.sha256(raw).hexdigest(),"source_imports":0,"models":0,
            "compilers":0,"native_calls":0,"library_loads":0,"guest_executions":0}
    create(root/"materialization-report.json",(json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
    print(json.dumps({"status":"PASS","files":len(rows),"bytes":report["bytes"]}))
if __name__=="__main__":main()
