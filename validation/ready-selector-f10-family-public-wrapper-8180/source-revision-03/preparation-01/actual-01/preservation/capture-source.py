import base64,hashlib,json,os,stat
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-f10-public-wrapper-preparation-l-02")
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
 if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or not 0<=a.st_size<=4194304:raise ValueError("regular bounded single-link file")
 f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  if M(os.fstat(f))!=M(a):raise ValueError("open stat")
  pieces=[];n=0
  while True:
   v=os.read(f,min(65536,4194305-n))
   if not v:break
   pieces.append(v);n+=len(v)
   if n>4194304:raise ValueError("read bound")
  b=b"".join(pieces)
  if len(b)!=a.st_size or M(os.fstat(f))!=M(a):raise ValueError("complete descriptor")
 finally:os.close(f)
 z=os.lstat(p)
 if M(z)!=M(a):raise ValueError("stable path")
 return b,{"path":str(p),"identity":I(b),"stat_before":M(a),"stat_after":M(z),"complete":True}
files=[
 ("report",ROOT/"data-01"/"preparation.json",True,None),
 ("stdout",ROOT/"prepare.stdout",True,None),
 ("stderr",ROOT/"prepare.stderr",True,None),
 ("preparer",ROOT/"prepare-wrapper-inputs.py",False,{"bytes":31512,"sha256":"d0e2d1f3b38bbd9779cf51650fdab33769857ea36a85c308e4f42d642c02502a","git_blob":"dbcceb59502b4957317b974c9add12dcee670f32"}),
 ("plan",ROOT/"frozen-preparation-plan.json",False,{"bytes":40562,"sha256":"e158dc1de136740268bd508c9808d996141e5783253fed9503119bbfe44e44cd","git_blob":"c08fbac7bbf10daa36eb3f0ae58559b067f38821"})]
out={"schema":"heptakernel.wrapper-revision03-preparation-whole-original-capture.v1","files":[],"preparer_replayed":False,"AST_checker_old_method_target_calls":0}
for role,path,keep,pin in files:
 b,r=R(path);r["role"]=role
 if pin is not None and r["identity"]!=pin:raise ValueError("fixed source/control identity")
 if keep:r["base64"]=base64.b64encode(b).decode("ascii")
 out["files"].append(r)
out["failure_absent"]=not os.path.lexists(ROOT/"data-01"/"failure.json")
out["data_directory_names"]=sorted(os.listdir(ROOT/"data-01"))
out["future_checker_paths"]=[{"path":str(p),"absent":not os.path.lexists(p)} for p in
 (DEST/"data-01",DEST/"admission-failure.json",DEST/"wrapper-01.stdout",DEST/"wrapper-01.stderr")]
out["complete_files"]=len(out["files"]);out["complete_bytes"]=sum(x["identity"]["bytes"] for x in out["files"])
s=json.dumps(out,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n"
if len(s)>900000:raise ValueError("bounded original capture")
print(s,end="")
