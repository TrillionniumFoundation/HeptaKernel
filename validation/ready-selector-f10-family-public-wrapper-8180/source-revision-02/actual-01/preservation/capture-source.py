import base64,hashlib,json,os,stat
from pathlib import Path
R=Path("/tmp/heptakernel-8180-f10-public-wrapper-l-01")
def M(s):
 return {k:str(v) for k,v in {"dev":s.st_dev,"ino":s.st_ino,"mode":s.st_mode,"nlink":s.st_nlink,"size":s.st_size,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}.items()}
def I(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p):
 q=Path("/")
 for x in p.parts[1:]:
  q=q/x
  if stat.S_ISLNK(os.lstat(q).st_mode):raise ValueError("symlink")
 a=os.lstat(p)
 if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_size>8388608:raise ValueError("file bounds")
 f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  if M(os.fstat(f))!=M(a):raise ValueError("open stat")
  parts=[];n=0
  while True:
   v=os.read(f,min(65536,8388609-n))
   if not v:break
   parts.append(v);n+=len(v)
   if n>8388608:raise ValueError("read bound")
  b=b"".join(parts)
  if len(b)!=a.st_size or M(os.fstat(f))!=M(a):raise ValueError("whole fd")
 finally:os.close(f)
 z=os.lstat(p)
 if M(z)!=M(a):raise ValueError("whole path")
 return b,{"path":str(p),"identity":I(b),"stat_before":M(a),"stat_after":M(z),"complete":True}
out={"schema":"heptakernel.public-wrapper-first-observation-preservation.v1","root":str(R),"fixed_sources":[],"files":[],"absent":[],"new_capture_only":True,"subject_replayed":False,"AST_or_old_method_decoder_compiler_target_calls":0,"stat_excludes_atime":True}
pins=[("check-public-wrapper-data.py",76938,"b5833b0c86c593658ac5b1b600b22cdf6fd6cf2debd94f8e5c9d52268e2ba0be","dfa4412b1e30f847a93d912b14782d20d5359a98"),("manifest.json",31885,"cca80d40265a1b2a319d6403f4954cfca6e5e7c2b8aabe4b9981d657d271ef9c","4b322a3728c30526d63675f6f231b30e83e99ad0"),("frozen-wrapper-recipe.json",22114,"9310196efdc3deec2552c8ea570cec525c8b18a55d3c4d508cc80ba87d65f866","6b70c22a8581c3b32a9d1537037f7060f4d8c9d3")]
total=0
for name,n,sha,git in pins:
 b,r=read(R/name)
 if r["identity"]!={"bytes":n,"sha256":sha,"git_blob":git}:raise ValueError("fixed pin")
 total+=len(b);out["fixed_sources"].append(r)
for name in ["wrapper-01.stdout","wrapper-01.stderr","admission-failure.json","data-01/begin.json","data-01/failure.json","data-01/wrapper-data-result.json"]:
 p=R/name
 if not os.path.lexists(p):out["absent"].append(str(p));continue
 b,r=read(p);total+=len(b)
 if total>12582912:raise ValueError("total bound")
 r["base64"]=base64.b64encode(b).decode("ascii");out["files"].append(r)
out["data_directory_names"]=sorted(os.listdir(R/"data-01")) if os.path.isdir(R/"data-01") else None
out["complete_read_files"]=len(out["fixed_sources"])+len(out["files"]);out["complete_read_bytes"]=total
text=json.dumps(out,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n"
if len(text)>900000:raise ValueError("transport bound")
print(text,end="")
