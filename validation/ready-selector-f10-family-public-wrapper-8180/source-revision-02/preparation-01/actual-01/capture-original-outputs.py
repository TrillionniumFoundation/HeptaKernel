import base64,hashlib,json,os,stat
from pathlib import Path
rows=json.loads("[{\"role\":\"report\",\"path\":\"/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/data-01/preparation.json\",\"limit\":2097152,\"private\":true,\"include\":true},{\"role\":\"stdout\",\"path\":\"/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/prepare.stdout\",\"limit\":262144,\"private\":false,\"include\":true},{\"role\":\"stderr\",\"path\":\"/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/prepare.stderr\",\"limit\":262144,\"private\":false,\"include\":true},{\"role\":\"method\",\"path\":\"/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/prepare-wrapper-inputs.py\",\"limit\":131072,\"private\":true,\"include\":false,\"pin\":{\"bytes\":31512,\"sha256\":\"3c352db27cc35adde604793396d93c5628ba668fc0004578e969c8f4a1a6db11\",\"git_blob\":\"9a8857b2c57cdcf7520be422fce9e1f9b49fee30\"}},{\"role\":\"plan\",\"path\":\"/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/frozen-preparation-plan.json\",\"limit\":131072,\"private\":true,\"include\":false,\"pin\":{\"bytes\":37727,\"sha256\":\"3f6c7d1b711bd8aff4699817c92dcdcaa63c4ecd7798ea5f2de43080219b99d3\",\"git_blob\":\"3a2f8718857380ef221b86453a052726b5c9cb41\"}}]")
data=Path("/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-01/data-01")
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def stable(s):
    return {k:str(getattr(s,"st_"+k)) for k in ("dev","ino","nlink","mode","size","mtime_ns","ctime_ns")}
def no_symlinks(p):
    q=Path("/")
    for part in p.parts[1:]:
        q=q/part;z=os.lstat(q)
        if stat.S_ISLNK(z.st_mode):raise ValueError("symlink")
        if q!=p and not stat.S_ISDIR(z.st_mode):raise ValueError("ancestor")
files={}
for row in rows:
    p=Path(row["path"]);no_symlinks(p);a=os.lstat(p)
    if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or not 0<=a.st_size<=row["limit"]:raise ValueError("metadata")
    if row["private"] and stat.S_IMODE(a.st_mode)!=0o600:raise ValueError("private mode")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        f0=os.fstat(fd);parts=[];length=0
        while True:
            b=os.read(fd,262144)
            if not b:break
            parts.append(b);length+=len(b)
            if length>row["limit"]:raise ValueError("read bound")
        f1=os.fstat(fd)
    finally:os.close(fd)
    z=os.lstat(p);raw=b"".join(parts)
    if not(stable(a)==stable(f0)==stable(f1)==stable(z)):raise ValueError("changed")
    ident=identity(raw)
    if "pin" in row and ident!=row["pin"]:raise ValueError("whole pin")
    result={"path":str(p),"identity":ident,"stat":stable(z),"mode":oct(stat.S_IMODE(z.st_mode))}
    if row["include"]:result["data_base64"]=base64.b64encode(raw).decode()
    files[row["role"]]=result
no_symlinks(data);directory=os.lstat(data)
if not stat.S_ISDIR(directory.st_mode) or stat.S_IMODE(directory.st_mode)!=0o700:raise ValueError("data directory")
names=sorted(os.listdir(data))
if names!=["preparation.json"]:raise ValueError("unexpected output files")
absent=json.loads("[\"/tmp/heptakernel-8180-f10-public-wrapper-l-01/data-01\",\"/tmp/heptakernel-8180-f10-public-wrapper-l-01/admission-failure.json\",\"/tmp/heptakernel-8180-f10-public-wrapper-l-01/wrapper-01.stdout\",\"/tmp/heptakernel-8180-f10-public-wrapper-l-01/wrapper-01.stderr\"]")
for s in absent:
    try:os.lstat(s)
    except FileNotFoundError:continue
    raise ValueError("checker path exists: "+s)
print(json.dumps({"schema":"heptakernel.wrapper-first-preparation-output-capture.v1","files":files,
"data_directory_names":names,"failure_absent":True,"future_checker_paths_absent":absent,
"five_complete_stable_reads":True,"preparer_replayed":False,"AST_calls":0,"wrapper_checker_calls":0},sort_keys=True))
