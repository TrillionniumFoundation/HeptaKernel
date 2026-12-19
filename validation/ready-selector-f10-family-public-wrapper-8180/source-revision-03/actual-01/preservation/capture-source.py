import base64, hashlib, json, os, resource, stat, sys
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CPU,(15,15))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
ROOT=Path("/tmp/heptakernel-8180-f10-public-wrapper-l-02")
PARTS=((0,350000),(350000,700000),(700000,948496))
def ident(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def stable(s):
    return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")}
def read(relative):
    path=ROOT/relative
    cur=Path("/")
    for component in path.parts[1:]:
        cur=cur/component
        if stat.S_ISLNK(os.lstat(cur).st_mode):
            raise ValueError("symlink path component")
    a=os.lstat(path)
    if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_size>2097152:
        raise ValueError("bounded regular single-link data required")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        b=os.fstat(fd)
        chunks=[];size=0
        while True:
            x=os.read(fd,65536)
            if not x:break
            size+=len(x)
            if size>2097152:raise ValueError("read limit")
            chunks.append(x)
        c=os.fstat(fd)
    finally:
        os.close(fd)
    d=os.lstat(path);raw=b"".join(chunks)
    if not (stable(a)==stable(b)==stable(c)==stable(d)) or len(raw)!=a.st_size:
        raise ValueError("stable whole file required")
    return raw,{"relative_path":relative,"identity":ident(raw),"before":stable(a),"after":stable(d),"equal":True}
if len(sys.argv)!=3 or sys.argv[1] not in ("0","1","2"):
    raise ValueError("exact part and expected SHA arguments")
part=int(sys.argv[1]);expected=sys.argv[2]
if (part==0 and expected!="INITIAL") or (part!=0 and (len(expected)!=64 or any(c not in "0123456789abcdef" for c in expected))):
    raise ValueError("first part and later whole SHA contract")
names=("data-01/wrapper-data-result.json","data-01/begin.json","wrapper-01.stdout","wrapper-01.stderr","check-public-wrapper-data.py","manifest.json")
raws={};receipts={}
for name in names:
    raws[name],receipts[name]=read(name)
report=raws[names[0]]
if len(report)!=948496:raise ValueError("fixed original report bytes")
if part!=0 and ident(report)["sha256"]!=expected:raise ValueError("whole report drift")
for name,pin in (
    ("check-public-wrapper-data.py",{"bytes":78658,"sha256":"086b4931ee7901535d71f118bab074908f5f202004478bd599296b1f383e729c","git_blob":"2953131a21f5f4b0e773cc695204cd22bbe5e76f"}),
    ("manifest.json",{"bytes":31885,"sha256":"7571fffa91b1c6df2839738b1afae6521d3b9d943d901722eb1f9502bf8175f9","git_blob":"c13eb134aa92398bdecdba948dbab0d934056f93"})
):
    if ident(raws[name])!=pin:raise ValueError("fixed source/manifest identity")
if os.path.lexists(ROOT/"data-01/failure.json") or os.path.lexists(ROOT/"admission-failure.json"):
    raise ValueError("failure file exists")
if sorted(os.listdir(ROOT/"data-01"))!=["begin.json","wrapper-data-result.json"]:
    raise ValueError("unexpected original output inventory")
lo,hi=PARTS[part];piece=report[lo:hi]
result={"schema":"heptakernel.wrapper-revision03-output-part-capture.v1","part":part,
        "whole_report":ident(report),"interval":[lo,hi],"piece":ident(piece),
        "piece_base64":base64.b64encode(piece).decode("ascii"),
        "whole_files":receipts,"whole_files_count":6,"whole_files_bytes":sum(len(x) for x in raws.values()),
        "data_directory_names":sorted(os.listdir(ROOT/"data-01")),"failure_absent":True,
        "subject_AST_decoder_compiler_target_calls":0}
if part==0:
    result["complete_small_originals"]={name:{"identity":ident(raws[name]),"base64":base64.b64encode(raws[name]).decode("ascii")} for name in names[1:4]}
print(json.dumps(result,sort_keys=True))
