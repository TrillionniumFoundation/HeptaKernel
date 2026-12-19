import hashlib,json,os,pathlib,stat
ROOT=pathlib.Path("/tmp/heptakernel-8180-f10-callee-compose-l-03")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def snap(s):
 return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")}
def read(p):
 for q in (p,)+tuple(p.parents):
  assert not q.is_symlink()
 a=p.lstat();assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=8388608
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  assert snap(os.fstat(fd))==snap(a)
  chunks=[];n=a.st_size
  while n:
   b=os.read(fd,min(n,1048576));assert b;chunks.append(b);n-=len(b)
  assert not os.read(fd,1) and snap(os.fstat(fd))==snap(a)
 finally:os.close(fd)
 assert snap(p.lstat())==snap(a)
 return b"".join(chunks),snap(a)
files={}
for name in ("preparation-report.json","prepare.stdout","prepare.stderr"):
 p=ROOT/"preparation-01"/name;b,s=read(p)
 assert stat.S_IMODE(p.lstat().st_mode)==0o600
 files[name]={**ident(b),"stat":s,"content":b.decode("ascii")}
r=json.loads(files["preparation-report.json"]["content"])
assert r["status"]=="ALL_45_INPUTS_OBSERVER_PLAN_COPIED_AND_AST_PARSED_NO_OBSERVATION"
assert r["saved_input_count"]==45 and r["complete_copy_count"]==47
assert r["observer_calls"]==r["new_module_calls"]==r["old_producer_decoder_or_target_calls"]==0
assert r["complete_sources_before"]==r["complete_sources_after"] and r["all_sources_and_copies_unchanged"] is True
assert len(r["literal_original_schema_bindings"])==13
copyrows=[]
for role,rec in r["complete_copies"].items():
 b,s=read(pathlib.Path(rec["path"]))
 assert ident(b)=={k:rec[k] for k in ("bytes","sha256","git_blob")} and s==rec["stat"]
 copyrows.append({"role":role,**ident(b),"original_stat_unchanged":True})
for name in ("data-01","observation-01.stdout","observation-01.stderr"):
 p=ROOT/name;assert not p.exists() and not p.is_symlink()
assert not (ROOT/"preparation-01"/"first-failure.json").exists()
print(json.dumps({"schema":"heptakernel.f10-callee-preparation-original-capture.v1","files":files,"all_47_copies_whole_read_and_unchanged":copyrows,"observation_paths_still_absent":True,"producer_or_observer_calls":0},sort_keys=True))
