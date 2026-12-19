#!/usr/bin/env python3
"""New saved-file custody only; no project method is imported or called."""
import base64, gzip, hashlib, io, json, os, stat, tarfile
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01")
OUT=Path("/tmp/heptakernel-8180-f12-pre-atomic-publication-r-01/custody")
def ident(b):
    return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def stamp(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
def read(p):
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>4*1024*1024: raise ValueError("regular file budget")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        if stamp(os.fstat(fd))!=stamp(s): raise ValueError("open identity")
        with os.fdopen(fd,"rb",closefd=False) as f: b=f.read(4*1024*1024+1)
        if len(b)!=s.st_size or stamp(os.fstat(fd))!=stamp(s): raise ValueError("read identity")
    finally: os.close(fd)
    if stamp(p.lstat())!=stamp(s): raise ValueError("path identity")
    return b,s
def write(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f: f.write(b);f.flush();os.fsync(f.fileno())
    if read(p)[0]!=b: raise ValueError("write readback")
def main():
    if OUT.exists(): raise ValueError("fresh output required")
    files=[]
    for p in sorted(ROOT.rglob("*")):
        st=p.lstat()
        if stat.S_ISDIR(st.st_mode): continue
        if not stat.S_ISREG(st.st_mode): raise ValueError("special file")
        n=p.relative_to(ROOT).as_posix()
        if any(x in ("",".","..") for x in n.split("/")): raise ValueError("path")
        files.append((n,p))
    if not 1<=len(files)<=64: raise ValueError("file count")
    content={}; rows=[]; total=0
    for n,p in files:
        b,s=read(p);total+=len(b)
        if total>16*1024*1024: raise ValueError("total budget")
        content[n]=b;rows.append(dict(archive_member=n,**ident(b),original_mode=format(stat.S_IMODE(s.st_mode),"04o"),archive_mode="0600"))
    result=content["data-01/f12-pre-atomic-proof-result.json"]
    if ident(result)!=dict(bytes=3831708,sha256="42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe",git_blob="5aa552d0407f5ffc3aa12d108b6d393dceac3c9f"): raise ValueError("result identity")
    if ident(content["original-execution.json"])["git_blob"]!="66c73843a036e3987ce728c925ca4729816c0b82": raise ValueError("execution identity")
    if "data-01/failure.json" in content or content["proof-01.stderr"]!=b"": raise ValueError("failure or stderr")
    for role,row in json.loads(result)["observer"]["inputs"].items():
        n=Path(row["path"]).relative_to(ROOT).as_posix()
        if ident(content[n])!={k:row[k] for k in ("bytes","sha256","git_blob")} or row["complete_postread_equal"] is not True: raise ValueError("input "+role)
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as tar:
        for row in rows:
            t=tarfile.TarInfo(row["archive_member"]);t.size=row["bytes"];t.mode=0o600;t.mtime=0;t.uid=t.gid=0;t.uname=t.gname=""
            tar.addfile(t,io.BytesIO(content[t.name]))
    raw=stream.getvalue();packed=gzip.compress(raw,compresslevel=9,mtime=0)
    with tarfile.open(fileobj=io.BytesIO(packed),mode="r:gz") as tar:
        members=tar.getmembers()
        if len(members)!=len(rows): raise ValueError("archive count")
        for t,row in zip(members,rows):
            if not t.isfile() or t.name!=row["archive_member"] or t.size!=row["bytes"] or t.mode!=0o600: raise ValueError("header")
            b=tar.extractfile(t).read()
            if b!=content[t.name] or ident(b)!={k:row[k] for k in ("bytes","sha256","git_blob")}: raise ValueError("member bytes")
    for n,p in files:
        if read(p)[0]!=content[n]: raise ValueError("whole source postread")
    OUT.mkdir(parents=True,mode=0o700);write(OUT/"original-data.tar.gz",packed)
    enc=base64.b64encode(packed).decode("ascii");parts=[]
    for i,start in enumerate(range(0,len(enc),65536),1):
        n="original-data.tar.gz.part-"+str(i).zfill(4)+".b64";b=(enc[start:start+65536]+"\n").encode("ascii")
        write(OUT/n,b);parts.append(dict(path=n,**ident(b)))
    joined="".join((OUT/r["path"]).read_text("ascii").strip() for r in parts)
    if base64.b64decode(joined,validate=True)!=packed: raise ValueError("part decode")
    manifest=dict(schema="heptakernel.ready-f12-pre-atomic-data-custody.v1",status="FULL_SAVED_DATA_ARCHIVE_AND_ALL_MEMBER_READBACK_PASS",
        method=ident(read(Path(__file__))[0]),source_root=str(ROOT),files=len(rows),uncompressed_member_bytes=total,
        raw_tar=ident(raw),gzip=ident(packed),members=rows,parts=parts,all_original_inputs_verified=True,all_source_postreads_equal=True,
        all_archive_members_complete_readback_equal=True,all_parts_complete_decode_equal=True,archive_extracts_performed=0,
        scope=dict(saved_data_reads_only=True,author_proof_calls=0,old_method_calls=0,compiler_calls=0,target_calls=0,guest_calls=0,refs_written=0))
    out=(json.dumps(manifest,indent=2)+"\n").encode();write(OUT/"archive-manifest.json",out)
    print(json.dumps(dict(status=manifest["status"],files=len(rows),uncompressed_member_bytes=total,gzip=ident(packed),parts=len(parts),manifest=ident(out)),separators=(",",":")))
if __name__=="__main__": main()
