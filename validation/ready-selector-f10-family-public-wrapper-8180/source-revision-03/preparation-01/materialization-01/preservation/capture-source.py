import base64,hashlib,json,os,stat
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-f10-public-wrapper-materialization-l-02")
CONTROL=Path("/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-02")
DEST=Path("/tmp/heptakernel-8180-f10-public-wrapper-l-02")
def I(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def M(s):
 return {k:str(getattr(s,"st_"+k)) for k in ("dev","ino","nlink","mode","size","mtime_ns","ctime_ns")}
def R(p):
 q=Path("/")
 for x in p.parts[1:]:
  q=q/x
  if stat.S_ISLNK(os.lstat(q).st_mode):raise ValueError("symlink component")
 a=os.lstat(p)
 if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or not 0<=a.st_size<=4194304:raise ValueError("regular bounded single-link")
 f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  if M(os.fstat(f))!=M(a):raise ValueError("open stat")
  pieces=[];n=0
  while True:
   c=os.read(f,min(65536,4194305-n))
   if not c:break
   pieces.append(c);n+=len(c)
   if n>4194304:raise ValueError("read bound")
  b=b"".join(pieces)
  if len(b)!=a.st_size or M(os.fstat(f))!=M(a):raise ValueError("descriptor stability")
 finally:os.close(f)
 z=os.lstat(p)
 if M(z)!=M(a):raise ValueError("path stability")
 return b,{"path":str(p),"identity":I(b),"stat_before":M(a),"stat_after":M(z),"complete":True}
items=[("report",ROOT/"materialization-report.json",True),
("stdout",ROOT/"materialize.stdout",True),("stderr",ROOT/"materialize.stderr",True),
("materializer",ROOT/"materialize-fixed-wrapper-data.py",False),
("payload",ROOT/"input-payload.json",False),
("preparer",CONTROL/"prepare-wrapper-inputs.py",False),
("plan",CONTROL/"frozen-preparation-plan.json",False)]
out={"schema":"heptakernel.wrapper-revision03-materialization-full-original-capture.v1","files":[],"source_or_subject_replayed":False,"AST_or_preparer_or_checker_or_target_calls":0}
for role,path,keep in items:
 b,r=R(path);r["role"]=role
 if keep:r["base64"]=base64.b64encode(b).decode("ascii")
 out["files"].append(r)
out["failure_absent"]=not os.path.lexists(ROOT/"failure.json")
out["future_paths"]=[{"path":str(p),"absent":not os.path.lexists(p)} for p in
 (DEST,CONTROL/"data-01",CONTROL/"prepare.stdout",CONTROL/"prepare.stderr",
 DEST/"data-01",DEST/"admission-failure.json",DEST/"wrapper-01.stdout",DEST/"wrapper-01.stderr")]
out["complete_files"]=len(out["files"])
out["complete_bytes"]=sum(x["identity"]["bytes"] for x in out["files"])
s=json.dumps(out,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n"
if len(s)>900000:raise ValueError("original capture transport bound")
print(s,end="")
