#!/usr/bin/env python3
"""Final fresh-path/recipe/source/inputs inventory only; checker is never imported."""
import ast,hashlib,json,os,stat
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-f11-composition-k-01")
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def sig(s):return [str(s.st_dev),str(s.st_ino),str(s.st_mode),str(s.st_size),str(s.st_mtime_ns),str(s.st_ctime_ns)]
def read(p,pin,limit):
 p=Path(p);s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_size<=limit
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  assert sig(os.fstat(fd))==sig(s)
  parts=[];n=0
  while True:
   c=os.read(fd,min(65536,limit+1-n))
   if not c:break
   n+=len(c);assert n<=limit;parts.append(c)
  b=b"".join(parts);assert sig(os.fstat(fd))==sig(s)==sig(p.lstat())
 finally:os.close(fd)
 assert ident(b)=={k:pin[k] for k in ("bytes","sha256","git_blob")}
 return b,{"path":str(p),**ident(b),"stat":sig(s)}
recipepin={"bytes":15987,"sha256":"70d03ab05d9fb49d8b07ab4fd47fe237d72aa801a30b2b4771ab83294176d0c4","git_blob":"bcbf06abf6234a0131cbf98114122ec4cdddeb24"}
for n in ["frozen-recipe.json","ARGUMENT.md","source-relations.json","fixed-inputs.json","preparation-originals.json"]:os.chmod(ROOT/n,0o600)
qb,qr=read(ROOT/"frozen-recipe.json",recipepin,1024*1024);q=json.loads(qb)
assert q["status"]=="SOURCE_FROZEN_NOT_CALLED" and q["input_count"]==41 and q["input_bytes"]==7482301
entries={**q["fixed_inputs"],"_new_method":q["method"],"_new_recipe":{"path":str(ROOT/"frozen-recipe.json"),**recipepin}}
before={};raw={}
for role,pin in entries.items():
 raw[role],before[role]=read(pin["path"],pin,4*1024*1024)
 assert stat.S_IMODE(Path(pin["path"]).lstat().st_mode)==0o600
tree=ast.parse(raw["_new_method"],filename=q["method"]["path"])
assign=next(x for x in tree.body if isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="FIXED" for t in x.targets))
literal=assign.value.args[0];assert isinstance(literal,ast.Constant) and isinstance(literal.value,str)
assert json.loads(literal.value)==q["fixed_inputs"]
defs=[x.name for x in tree.body if isinstance(x,(ast.FunctionDef,ast.ClassDef))]
assert len(defs)==len(set(defs))==43
assert len(raw)==43 and sum(len(b) for b in raw.values())==7622087
assert q["method"]["sha256"] in q["invocation"]["cmd"] and q["method"]["path"] in q["invocation"]["cmd"]
hosts=[]
for hp in q["runtime_files"]:
 assert os.path.realpath(hp["path"])==hp["resolved"] and os.access(hp["resolved"],os.X_OK)
 _,hr=read(hp["resolved"],hp,128*1024*1024);hosts.append(hr)
fresh={}
for p in [q["output"]["directory"],q["output"]["stdout"],q["output"]["stderr"]]:
 assert not Path(p).exists() and not Path(p).is_symlink();fresh[p]="ABSENT"
after={}
for role,pin in entries.items():
 _,r=read(pin["path"],pin,4*1024*1024);assert r==before[role];after[role]={"equal":True,"before":before[role],"after":r}
for hp,hr in zip(q["runtime_files"],hosts):assert read(hp["resolved"],hp,128*1024*1024)[1]==hr
r={"schema":"heptakernel.f11-composition-final-static-preparation.v1","status":"WHOLE_SOURCE_RECIPE_INPUTS_AST_AND_FRESH_PATHS_ONLY","method":ident(Path(__file__).read_bytes()),"new_checker_calls":0,"old_method_calls":0,"target_calls":0,"files":43,"bytes":7622087,"AST_declarations":defs,"source_fixed_table_equals_recipe":True,"whole_before_after":after,"runtime_files_separate_from_fixed_input_budget":hosts,"fresh_paths":fresh,"invocation_not_called":q["invocation"]}
b=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode()
fd=os.open(ROOT/"final-preparation-02.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:f.write(b)
assert (ROOT/"final-preparation-02.json").read_bytes()==b
print(b.decode(),end="")
