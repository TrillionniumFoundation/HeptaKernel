import hashlib,json,os,pathlib,stat
ROOT=pathlib.Path("/tmp/heptakernel-8180-f10-callee-compose-l-01")
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def snap(s):return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")}
files={}
for rel in ("observation-01.stdout","observation-01.stderr","data-01/begin.json","data-01/composition-result.json","data-01/observer-report.json","data-01/first-failure.json"):
 p=ROOT/rel
 for q in (p.parent,)+tuple(p.parent.parents):assert not q.is_symlink()
 try:a=p.lstat()
 except FileNotFoundError:files[rel]={"absent":True};continue
 assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and stat.S_IMODE(a.st_mode)==0o600 and a.st_size<=8388608
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  assert snap(os.fstat(fd))==snap(a);parts=[];left=a.st_size
  while left:
   b=os.read(fd,min(left,1048576));assert b;parts.append(b);left-=len(b)
  assert not os.read(fd,1) and snap(os.fstat(fd))==snap(a)
 finally:os.close(fd)
 assert snap(p.lstat())==snap(a)
 b=b"".join(parts);files[rel]={**ident(b),"stat":snap(a),"content":b.decode("ascii")}
print(json.dumps({"schema":"heptakernel.f10-callee-original-failure-saved-capture.v1","files":files,"observer_or_module_calls":0},sort_keys=True))
