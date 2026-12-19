import base64,hashlib,json,os,stat
from pathlib import Path
root=Path("/tmp/heptakernel-8180-f10-public-wrapper-materialization-l-01")
rows=json.loads("[{\"role\":\"materialization_report\",\"name\":\"materialization-report.json\",\"limit\":2097152,\"include\":true},{\"role\":\"stdout\",\"name\":\"materialize.stdout\",\"limit\":262144,\"include\":true},{\"role\":\"stderr\",\"name\":\"materialize.stderr\",\"limit\":262144,\"include\":true},{\"role\":\"materializer_source\",\"name\":\"materialize-fixed-wrapper-data.py\",\"limit\":131072,\"include\":false,\"pin\":{\"bytes\":15246,\"sha256\":\"8e611f9e9e0ef3133a97d61e8753379f194924eec40745e5f9b93381dd3090f1\",\"git_blob\":\"9fa0dfc18d170af9e8a5b2cbfe94a297b2ec6a39\"}},{\"role\":\"stdin_payload\",\"name\":\"input-payload.json\",\"limit\":4194304,\"include\":false,\"pin\":{\"bytes\":3458205,\"sha256\":\"9b849c3807c652a80f92ff2af1c15369d570a732d3d6c8e23ecb8685121ed0ec\",\"git_blob\":\"b2db7d7e5f3084f7ed81bb86846dc19c9cdf241f\"}}]")
def stable(s):
    return {k:str(getattr(s,"st_"+k)) for k in ("dev","ino","nlink","mode","size","mtime_ns","ctime_ns")}
def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def chain(p):
    q=Path("/")
    for part in p.parts[1:]:
        q=q/part
        s=os.lstat(q)
        if stat.S_ISLNK(s.st_mode): raise ValueError("symlink")
        if q!=p and not stat.S_ISDIR(s.st_mode): raise ValueError("ancestor")
out={}
for row in rows:
    p=root/row["name"];chain(p);a=os.lstat(p)
    if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or stat.S_IMODE(a.st_mode)!=0o600 or a.st_size>row["limit"]: raise ValueError("metadata")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        first=os.fstat(fd);parts=[];count=0
        while True:
            b=os.read(fd,262144)
            if not b:break
            parts.append(b);count+=len(b)
            if count>row["limit"]:raise ValueError("bound")
        last=os.fstat(fd)
    finally:os.close(fd)
    z=os.lstat(p);b=b"".join(parts)
    if not(stable(a)==stable(first)==stable(last)==stable(z)):raise ValueError("changed")
    value={"path":str(p),"identity":ident(b),"stat":stable(z)}
    if "pin" in row and value["identity"]!=row["pin"]:raise ValueError("fixed pin")
    if row["include"]:value["data_base64"]=base64.b64encode(b).decode()
    out[row["role"]]=value
paths=[root/"failure.json",Path("/tmp/heptakernel-8180-f10-public-wrapper-l-01"),
       Path("/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/data-01"),
       Path("/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/prepare.stdout"),
       Path("/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/prepare.stderr")]
for p in paths:
    try:os.lstat(p)
    except FileNotFoundError:continue
    raise ValueError("expected absent "+str(p))
print(json.dumps({"schema":"heptakernel.wrapper-materialization-original-capture.v1","files":out,"all_five_complete_reads":True,"absent_paths":[str(p) for p in paths],"subject_or_preparer_AST_calls":0},sort_keys=True))
