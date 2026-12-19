import hashlib,json,os,pathlib,stat,sys
ROOT=pathlib.Path("/tmp/heptakernel-8180-f10-callee-compose-l-01")
PLAN={"bytes":39982,"sha256":"91ac60b4c8065eed87c095094621f29159cddf85eea8f0cfcbd06aa3ddd7c35e","git_blob":"40f8c257dbf36cfad0300e39efa037612857c0a0"}
OBSERVER={"bytes":32473,"sha256":"663ccfe22602ac7075f5804e1194167a79d20f935156e4787c8feac34ceaddd7","git_blob":"74550373b12c10fc59d1df067d3d15dce976e62a"}
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def snap(s):return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")}
def whole(p,pin,mode):
 for q in (p,)+tuple(p.parents):assert not q.is_symlink()
 a=p.lstat();assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and stat.S_IMODE(a.st_mode)==mode and a.st_size==pin["bytes"] and a.st_size<=67108864
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  assert snap(os.fstat(fd))==snap(a)
  out=[];n=a.st_size
  while n:
   b=os.read(fd,min(n,1048576));assert b;out.append(b);n-=len(b)
  assert not os.read(fd,1) and snap(os.fstat(fd))==snap(a)
 finally:os.close(fd)
 assert snap(p.lstat())==snap(a)
 b=b"".join(out);assert ident(b)=={k:pin[k] for k in ("bytes","sha256","git_blob")}
 return b,{"path":str(p),**ident(b),"stat":snap(a)}
assert sys.version_info[:2]==(3,12) and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
for p in (ROOT,ROOT/"inputs"):assert stat.S_ISDIR(p.lstat().st_mode) and stat.S_IMODE(p.lstat().st_mode)==0o700 and not p.is_symlink()
pb,pr=whole(ROOT/"input-plan.json",PLAN,0o600);plan=json.loads(pb)
_,sr=whole(ROOT/"observe-callee-composition-once.py",OBSERVER,0o600)
rows={"input_plan":pr,"observer":sr}
assert len(plan["inputs"])==45 and len({x["role"] for x in plan["inputs"]})==45
for e in plan["inputs"]:
 assert e["filename"]==e["role"]+".data" and all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in e["role"])
 _,rows["input:"+e["role"]]=whole(ROOT/"inputs"/e["filename"],e,0o600)
for e in plan["host_files"]:
 _,rows["host:"+e["role"]]=whole(pathlib.Path(e["path"]),e,e["mode"])
assert len(rows)==51
fresh=[ROOT/"data-01",ROOT/"observation-01.stdout",ROOT/"observation-01.stderr"]
for p in fresh:assert not p.exists() and not p.is_symlink()
print(json.dumps({"schema":"heptakernel.f10-callee-first-observation-fresh-preflight.v1","status":"ALL_51_WHOLE_FIXED_FILES_AND_THREE_FRESH_PATHS_MATCH","files":rows,"whole_file_count":51,"whole_saved_inputs":45,"saved_input_bytes":sum(e["bytes"] for e in plan["inputs"]),"fresh_paths":[str(p) for p in fresh],"observer_or_module_calls":0},sort_keys=True))
