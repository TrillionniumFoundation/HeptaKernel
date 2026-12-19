#!/usr/bin/env python3
"""New preparation only: complete immutable data copies and AST; no checker call."""
import ast,hashlib,json,os,stat,time
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-f11-composition-k-01")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def st(x):
 return [str(x.st_dev),str(x.st_ino),str(x.st_mode),str(x.st_size),str(x.st_mtime_ns),str(x.st_ctime_ns)]
def whole(p,pin=None):
 p=Path(p);s=p.lstat()
 assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_size<=4*1024*1024
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  assert st(os.fstat(fd))==st(s)
  with os.fdopen(fd,"rb",closefd=False) as f:b=f.read(4*1024*1024+1)
  assert st(os.fstat(fd))==st(s)==st(p.lstat()) and len(b)==s.st_size
 finally:os.close(fd)
 if pin:assert ident(b)=={k:pin[k] for k in ("bytes","sha256","git_blob")}
 return b,{"path":str(p),**ident(b),"stat":st(s)}
def fresh(p,b):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  n=0
  while n<len(b):
   z=os.write(fd,b[n:]);assert z>0;n+=z
  os.fsync(fd)
 finally:os.close(fd)
 assert whole(p,ident(b))[0]==b
meta=json.loads((ROOT/"fixed-input-origins.json").read_bytes());fixed=meta["fixed"];origins=meta["origins"]
assert len(fixed)==len(origins)==41
pending=[];source_receipts={}
for role,pin in fixed.items():
 if "original_path" in origins[role]:
  assert not Path(pin["path"]).exists()
  b,r=whole(origins[role]["original_path"],pin);pending.append((role,b));source_receipts[role]=r
for role,b in pending:fresh(Path(fixed[role]["path"]),b)
for role,pin in fixed.items():os.chmod(pin["path"],0o600)
os.chmod(ROOT/"join_f11_conditional.py",0o600)
before={};post={};schema={};floating=[]
for role,pin in fixed.items():
 b,r=whole(pin["path"],pin);assert stat.S_IMODE(Path(pin["path"]).lstat().st_mode)==0o600;before[role]=r
 if b[:1] in (b"{",b"["):
  floats=[]
  x=json.loads(b,parse_float=lambda s:(floats.append(s) or {"float_metadata_text":s}))
  schema[role]={"top_type":type(x).__name__,"keys":list(x) if isinstance(x,dict) else None,"fractional_tokens":floats}
  if floats:floating.append(role)
s,sm=whole(ROOT/"join_f11_conditional.py",{"bytes":123799,"sha256":"f6ba1838575a0b434872030b01c3101974197f84c9ffe9a9b6b8b80acb8d23b7","git_blob":"cbb0ff66c70e7e319cfabe61b57565927103a55c"})
tree=ast.parse(s,filename="join_f11_conditional.py")
defs=[n.name for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))]
assert len(defs)==len(set(defs))
for role,pin in fixed.items():
 _,after=whole(pin["path"],pin);assert after==before[role];post[role]={"before":before[role],"after":after,"equal":True}
_,sa=whole(ROOT/"join_f11_conditional.py",ident(s));assert sa==sm
fresh_outputs={}
for p in (ROOT/"data-01",ROOT/"join-01.stdout",ROOT/"join-01.stderr"):
 assert not p.exists() and not p.is_symlink();fresh_outputs[str(p)]="ABSENT"
report={"schema":"heptakernel.f11-composition-new-data-source-preparation.v1","status":"SOURCE_AST_AND_WHOLE_DATA_PREPARATION_ONLY",
 "source":sm,"source_after":sa,"input_count":41,"input_bytes":sum(x["bytes"] for x in fixed.values()),
 "whole_source_input_count":42,"original_copy_receipts":source_receipts,"copies_written":len(pending),
 "input_before_after":post,"AST_definitions":defs,"JSON_schema_top":schema,"metadata_fractional_token_roles":floating,
 "fresh_outputs":fresh_outputs,"checker_calls":0,"old_method_calls":0,"target_calls":0,"method":ident(Path(__file__).read_bytes())}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode();fresh(ROOT/"preparation-01.json",raw)
print(raw.decode(),end="")
