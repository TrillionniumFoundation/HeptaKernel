# SPDX-License-Identifier: GPL-2.0-only
"""Preserve complete new data evidence; no producer or target is invoked."""
import base64, gzip, hashlib, io, json, os, stat, tarfile
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-next-nine-stack-data-peer-01")
OUT=ROOT/"custody"
def need(ok,why):
    if not ok: raise ValueError(why)
def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(path,limit=4<<20):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd); need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=limit,"bounded original data")
        value=bytearray()
        while len(value)<a.st_size:
            block=os.read(fd,min(65536,a.st_size-len(value))); need(block,"whole read"); value.extend(block)
        need(os.read(fd,1)==b"","no suffix")
        b=os.fstat(fd); c=os.stat(path,follow_symlinks=False)
        key=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(key(a)==key(b)==key(c),"unchanged original during read")
        return bytes(value),stat.S_IMODE(a.st_mode)
    finally: os.close(fd)
def save(path,raw):
    need(len(raw)<=4<<20,"bounded preservation output")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        v=memoryview(raw)
        while v:
            n=os.write(fd,v); need(n>0,"whole preservation write"); v=v[n:]
        os.fsync(fd)
    finally: os.close(fd)
    need(read(path)[0]==raw,"whole retained readback")
def data(v): return (json.dumps(v,indent=2,sort_keys=True)+"\n").encode("ascii")
def main():
    os.umask(0o077)
    OUT.mkdir(mode=0o700,exist_ok=False)
    plan=json.loads(read(ROOT/"inputs.json")[0])
    expected={"inputs/"+r["name"] for r in plan["files"]}
    expected.update({"inputs.json","prepare-inputs.py","preparation-started.json","preparation.json",
      "preparation.stdout","preparation.stderr","preflight-stack-data.py","preflight.stdout","preflight.stderr",
      "review-stack-difference.py","analysis-01/started.json","analysis-01/result.json",
      "analysis.stdout","analysis.stderr","original-executions.json","README.md","preserve-data.py"})
    actual=set()
    for p in ROOT.rglob("*"):
        rel=p.relative_to(ROOT)
        if rel.parts[0]=="custody": continue
        st=p.lstat()
        need(not stat.S_ISLNK(st.st_mode),"no evidence symlink")
        if stat.S_ISDIR(st.st_mode): continue
        need(stat.S_ISREG(st.st_mode),"only original regular files")
        actual.add(rel.as_posix())
    need(actual==expected and len(actual)==36,"complete fixed original file set")
    originals={}; rows=[]
    for name in sorted(actual):
        value,mode=read(ROOT/name)
        originals[name]=value
        rows.append({"path":name,"original_mode":oct(mode),**ident(value)})
    need(ident(originals["analysis-01/result.json"])==
      {"bytes":108866,"sha256":"8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
       "git_blob":"c560f0bc36d1ed51f97310b8948f8129234fa485"},"whole original result")
    result=json.loads(originals["analysis-01/result.json"])
    need(result["status"]=="EXACT_THREE_CALL_OPERAND_DELTA_CONDITIONAL_STACK_LIMIT_MET"
         and not originals["analysis.stderr"] and not originals["preflight.stderr"]
         and not originals["preparation.stderr"],"complete original successful data streams")
    buffer=io.BytesIO()
    with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(originals):
            raw=originals[name]
            member=tarfile.TarInfo(name); member.size=len(raw); member.mode=0o600
            member.uid=member.gid=member.mtime=0; member.uname=member.gname=""
            archive.addfile(member,io.BytesIO(raw))
    tar=buffer.getvalue(); need(len(tar)<=4<<20,"bounded tar")
    zipped=gzip.compress(tar,compresslevel=9,mtime=0)
    save(OUT/"original-data.tar.gz",zipped)
    need(gzip.decompress(read(OUT/"original-data.tar.gz")[0])==tar,"whole gzip roundtrip")
    with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as archive:
        members=archive.getmembers()
        need(len(members)==len(originals) and {m.name for m in members}==set(originals),"whole archive members")
        for m in members:
            need(m.isfile() and m.mode==0o600 and not m.linkname and m.size==len(originals[m.name]),
                 "bounded regular archive data member")
            stream=archive.extractfile(m); need(stream is not None,"whole archive stream")
            need(stream.read()==originals[m.name],"whole member bytes")
    encoding=base64.b64encode(zipped).decode("ascii"); parts=[]
    for n,start in enumerate(range(0,len(encoding),262144),1):
        name="original-data.tar.gz.base64.part-%04d"%n
        payload=(encoding[start:start+262144]+"\n").encode("ascii")
        save(OUT/name,payload)
        parts.append({"path":name,**ident(payload)})
    joined="".join(read(OUT/p["path"])[0].decode("ascii").removesuffix("\n") for p in parts)
    need(base64.b64decode(joined,validate=True)==zipped,"whole saved base64 decoding")
    for name,value in originals.items(): need(read(ROOT/name)[0]==value,"whole original postread")
    report={"schema":"heptakernel.next-nine-stack-data-originals-archive.v1",
            "status":"COMPLETE_ORIGINAL_DATA_ARCHIVE_AND_POSTREAD_VERIFIED",
            "original_file_count":len(rows),"original_file_bytes":sum(r["bytes"] for r in rows),
            "original_files":rows,"archive_members_mode":"0600 regular data copies",
            "tar":ident(tar),"gzip":ident(zipped),"base64_parts":parts,
            "complete_gzip_tar_members_and_base64_roundtrip":True,
            "all_original_postreads_unchanged":True,
            "old_analyzer_calls":0,"objdump_calls":0,"compiler_calls":0,
            "target_calls":0,"guest_boots":0,"producer_replays":0}
    save(OUT/"archive-manifest.json",data(report))
    print(json.dumps({"status":report["status"],"files":len(rows),
      "bytes":report["original_file_bytes"],"gzip_bytes":len(zipped),"parts":len(parts),
      "producer_replays":0},sort_keys=True))
if __name__=="__main__": main()
