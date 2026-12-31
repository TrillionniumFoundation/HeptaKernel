#!/usr/bin/python3
"""Materialize exact ordinary production VFS baseline bytes, without imports."""
import hashlib,json,os,stat,sys
from pathlib import Path,PurePosixPath
ROOT=Path("/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1")
WORKTREE=ROOT/"worktree"
MANIFEST=Path("/tmp/heptakernel-0095-poll0-dispatch-source-controller-r1/baseline-manifest.json")
MANIFEST_SHA="58b713d6e3f636941907366d84622dbd1ebf10f285b89528e2b4c2f7e3a0dee1"
BATCH_SHA=["0bd22a7fbe0186fefb9444fe98a8dc33e0534b4d59872c335e4c2344e8a634cf","351ef4ebedd254ca884fe06f99aa2d6e329798d476a32e56d6a1425725516d78","b484c5ed9619e918a4f9f637e9456d95709aebfe8c477fb4f137d28f634f908f","01f481c2a93e71bf4ffd25d1b00d9bbefba4e8c3d15a32686342fbc6545390f6"]
COPY_ROOT=Path("/tmp/heptakernel-0095-poll0-desktop-native-r2/worktree")
def sha(b):return hashlib.sha256(b).hexdigest()
def read(path):
    for parent in list(path.parents)[:-1]:
        if not stat.S_ISDIR(os.lstat(parent).st_mode):raise ValueError("non-directory parent")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):raise ValueError("nonregular file")
        data=[]
        while True:
            b=os.read(fd,1048576)
            if not b:break
            data.append(b)
        after=os.fstat(fd)
        attrs=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if attrs(before)!=attrs(after):raise ValueError("changed file")
        return b"".join(data),stat.S_IMODE(before.st_mode)
    finally:os.close(fd)
def create(path,b,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(b);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
def main():
    raw=sys.stdin.buffer.read(1048577)
    if len(raw)>1048576:raise ValueError("stdin bound")
    spec=json.loads(raw);i=spec["batch_index"]
    if type(i)is not int or i not in range(4) or spec["batch_count"]!=4 or sha(raw)!=BATCH_SHA[i]:
        raise ValueError("exact batch identity")
    mb,_=read(MANIFEST)
    if len(mb)!=50540 or sha(mb)!=MANIFEST_SHA:raise ValueError("manifest identity")
    manifest=json.loads(mb);expected={r["path"]:r for r in manifest["files"]}
    if len(expected)!=117:raise ValueError("baseline count")
    if i==0:ROOT.mkdir(mode=0o755)
    else:
        prior=json.loads(read(ROOT/("stage-batch-%d.json"%(i-1)))[0])
        if prior["status"]!="PASS" or prior["batch_index"]!=i-1:raise ValueError("prior batch")
    written=[]
    for item in spec["rows"]:
        path=item["path"];parts=PurePosixPath(path).parts
        if path not in expected or PurePosixPath(path).is_absolute() or ".." in parts or any(p.startswith(".") for p in parts):
            raise ValueError("baseline path")
        row=expected[path]
        if "copy_from" in item:
            if Path(item["copy_from"])!=COPY_ROOT/path:raise ValueError("copy source")
            b,mode=read(Path(item["copy_from"]))
            if mode!=row["mode"]:raise ValueError("copy mode")
        else:b=item["content"].encode()
        oid=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
        if len(b)!=row["bytes"] or sha(b)!=row["sha256"] or oid!=row["git_blob"]:
            raise ValueError("source identity:"+path)
        create(WORKTREE/path,b,row["mode"])
        actual,mode=read(WORKTREE/path)
        if actual!=b or mode!=row["mode"]:raise ValueError("source readback")
        written.append({"path":path,"bytes":len(b),"sha256":sha(b),"git_blob":oid,"mode":mode})
    report={"schema":"heptakernel.poll-zero-dispatch-baseline-stage.v1","status":"PASS",
            "batch_index":i,"batch_count":4,"files":len(written),"bytes":sum(r["bytes"] for r in written),
            "input_sha256":sha(raw),"manifest_sha256":MANIFEST_SHA,"inputs":written,
            "source_imports":0,"compilers":0,"targets":0,"library_loads":0,"guests":0}
    create(ROOT/("stage-batch-%d.json"%i),(json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
    if i==3:
        for row in expected.values():
            b,mode=read(WORKTREE/row["path"])
            if len(b)!=row["bytes"] or sha(b)!=row["sha256"] or mode!=row["mode"]:raise ValueError("final baseline")
        freeze={"schema":"heptakernel.poll-zero-dispatch-baseline-freeze.v1","status":"PASS",
                "files":117,"bytes":3085480,"manifest_sha256":MANIFEST_SHA,"inputs":manifest["files"],
                "batch_sha256":BATCH_SHA,"source_imports":0,"compilers":0,"targets":0,"library_loads":0,"guests":0}
        create(ROOT/"baseline-freeze.json",(json.dumps(freeze,indent=2,sort_keys=True)+"\n").encode())
    print(json.dumps({"status":"PASS","batch_index":i,"files":len(written),"bytes":report["bytes"]}))
if __name__=="__main__":main()
