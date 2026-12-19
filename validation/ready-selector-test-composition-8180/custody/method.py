#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve fixed inputs and two existing data-check records without running them."""
import base64,gzip,hashlib,io,json,os,re,stat,sys,tarfile
from pathlib import Path
HOME=Path("/tmp/heptakernel-8180-ready-tests-r-01")
CONTROL=HOME/"custody-control.json"
CONTROL_GIT="c5ef3ddeade57205eb2f58a25bfe558fe86478be"

def need(ok,label):
    if not ok:raise ValueError(label)
def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=2<<20,"file type/size")
        parts=[];left=a.st_size+1
        while left:
            b=os.read(fd,min(left,65536))
            if not b:break
            parts.append(b);left-=len(b)
        raw=b"".join(parts);z=os.fstat(fd)
        need(len(raw)==a.st_size,"input length")
        need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
             (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"input race")
        return raw,format(stat.S_IMODE(a.st_mode),"04o")
    finally:os.close(fd)
def js(v):return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def write(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(b)
        while v:
            n=os.write(fd,v);need(n>0,"write");v=v[n:]
    finally:os.close(fd)
    need(read(p)[0]==b,"output readback")
def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,"isolated")
    control,_=read(CONTROL);need(ident(control)["git_blob"]==CONTROL_GIT,"control pin")
    rows=json.loads(control)["files"];need(len(rows)==68,"68 original files")
    payload={};records=[];paths=set()
    for r in rows:
        name=r["member"]
        need(re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",name) and
             all(x not in (".","..") for x in name.split("/")),"member path")
        need(name not in payload and r["file"] not in paths,"member uniqueness")
        b,mode=read(r["file"]);need(ident(b)=={k:r[k] for k in ("bytes","sha256","git_blob")},"whole identity")
        payload[name]=b;paths.add(r["file"])
        records.append({**r,"original_mode":mode,"archive_mode":"0600"})
    total=sum(map(len,payload.values()));need(total<=8<<20,"scene bound")
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(payload):
            t=tarfile.TarInfo(name);t.size=len(payload[name]);t.mode=0o600
            t.uid=t.gid=t.mtime=0;t.uname=t.gname=""
            archive.addfile(t,io.BytesIO(payload[name]))
    tar=stream.getvalue();gz=gzip.compress(tar,compresslevel=9,mtime=0)
    b64=base64.b64encode(gz)+b"\n"
    need(base64.b64decode(b64[:-1],validate=True)==gz,"complete base64")
    recovered=gzip.decompress(gz);need(recovered==tar,"complete gzip")
    with tarfile.open(fileobj=io.BytesIO(recovered),mode="r:") as archive:
        members=archive.getmembers();need([m.name for m in members]==sorted(payload),"full inventory")
        for m in members:
            need(m.isfile() and m.mode==0o600 and m.uid==m.gid==m.mtime==0,"member type/mode")
            need(archive.extractfile(m).read()==payload[m.name],"complete member")
    for r in records:need(read(r["file"])[0]==payload[r["member"]],"original postread")
    need(read(CONTROL)[0]==control,"control postread")
    out=HOME/"custody-01";out.mkdir(mode=0o700,exist_ok=False)
    index={"schema":"heptakernel.ready-test-complete-scene-index.v1","members":records,
           "member_count":68,"member_bytes":total,"original_input_files":58,
           "original_run_records":10,"control":ident(control)}
    write(out/"complete-data-scene.tar.gz",gz)
    write(out/"complete-data-scene.tar.gz.base64",b64)
    write(out/"archive-index.json",js(index))
    method,_=read(Path(__file__).resolve())
    result={"schema":"heptakernel.ready-test-complete-scene-custody-result.v1",
            "status":"WHOLE_ARCHIVE_ALL_MEMBERS_AND_ORIGINAL_POSTREAD_PASS",
            "method":ident(method),"control":ident(control),"members":68,"member_bytes":total,
            "archive":ident(gz),"base64":ident(b64),"index":ident(js(index)),
            "uncompressed_tar":ident(tar),"all_members_readback":True,"all_originals_postread":True,
            "old_project_test_calls":0,"HIA_compiler_calls":0,"native_calls":0,"guest_calls":0}
    write(out/"result.json",js(result));print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
