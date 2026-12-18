#!/usr/bin/env python3
"""Data-only staging and AST validation; no candidate module or function called."""
import ast,hashlib,json,os,stat
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-boot101-callers-50274393089-01")
TASK=ROOT/"task"
SOURCES=ROOT/"sources"
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def match(p,pin):
 b=p.read_bytes();assert ident(b)=={k:pin[k] for k in ("bytes","sha256","git_blob")};return b
p=json.loads((TASK/"plan.json").read_bytes())
for path in ROOT.rglob("*"):
 if path.is_file():path.chmod(0o600)
tool=Path("/usr/bin/x86_64-linux-gnu-objdump").read_bytes()
assert ident(tool)=={k:p["system_files"]["/usr/bin/x86_64-linux-gnu-objdump"][k] for k in ("bytes","sha256","git_blob")}
with (TASK/"tool.snapshot").open("xb") as f:
 f.write(tool);f.flush();os.fsync(f.fileno())
(TASK/"tool.snapshot").chmod(0o600)
sources={}
for pin in p["checkout_sources"]:
 b=match(SOURCES/pin["path"],pin);assert stat.S_IMODE((SOURCES/pin["path"]).stat().st_mode)==0o600
 sources[pin["path"]]=b
 if pin["path"].endswith((".py",".py.in")):ast.parse(b)
ast.parse((TASK/"controller.py").read_bytes())
assert ident((TASK/"controller.py").read_bytes())==p["controller"]
assert set(sources)=={path.relative_to(SOURCES).as_posix() for path in SOURCES.rglob("*") if path.is_file()}
rel=json.loads((TASK/"source-binding-relation.json").read_bytes())
functions={}
for row in rel["sources"]:
 b=sources[row["path"]];before=row["before"].encode();after=row["after"].encode()
 assert b.count(after)==1
 old=b.replace(after,before);assert ident(old)==row["baseline"] and old.count(before)==1 and old.replace(before,after)==b
 bt=ast.parse(old);at=ast.parse(b)
 def defs(tree,raw):
  text=raw.decode();return {n.name:ast.get_source_segment(text,n) for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))}
 assert defs(bt,old)==defs(at,b);functions[row["path"]]=len(defs(bt,old))
 actual=[n for n in at.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="ACTUAL_BINDING" for t in n.targets)]
 assert len(actual)==1 and isinstance(ast.literal_eval(actual[0].value),dict)
initial={}
saved=Path(p["roots"]["setup"])
assert len(p["original175"])==175
assert set(p["original175"])=={path.relative_to(saved).as_posix() for path in saved.rglob("*") if path.is_file()}
for name,pin in p["original175"].items():
 path=saved/name;b=match(path,pin);assert stat.S_IMODE(path.stat().st_mode)==pin["mode"];initial[str(path)]={**ident(b),"mode":pin["mode"]}
for name,pin in p["system_files"].items():
 path=Path(name);b=match(path,pin);assert path.resolve(strict=True)==path and stat.S_IMODE(path.stat().st_mode)==pin["mode"]
for root_name in ("task","checkout","setup"):
 r=Path(p["roots"][root_name]);assert r.resolve(strict=True)==r
 for path in r.rglob("*"):
  assert not path.is_symlink()
  if path.is_file():initial[str(path)]={**ident(path.read_bytes()),"mode":stat.S_IMODE(path.stat().st_mode)}
for name,pin in p["system_files"].items():initial[name]=pin
total=sum(row["bytes"] for row in initial.values());assert total<=128*1024*1024
result={"schema":"heptakernel.boot101-formal-callers-staging-ast-check.v1","status":"PASS",
 "controller":ident((TASK/"controller.py").read_bytes()),"plan":ident((TASK/"plan.json").read_bytes()),
 "source_count":len(sources),"source_bytes":sum(map(len,sources.values())),"binding_functions_unchanged":functions,
 "original_files":175,"original_bytes":sum(row["bytes"] for row in p["original175"].values()),
 "actual_environment_files":len(p["system_files"]),"actual_environment_bytes":sum(row["bytes"] for row in p["system_files"].values()),
 "initial_physical_files":len(initial),"initial_physical_bytes":total,"maximum_physical_bytes":128*1024*1024,
 "original_objdump_calls":0,"original_prove_calls":0,"candidate_module_loads":0,"guest_entries":0}
out=TASK/"checks/staging-report.json"
with out.open("xb") as f:f.write((json.dumps(result,sort_keys=True,indent=2)+"\n").encode());f.flush();os.fsync(f.fileno())
print(json.dumps(result,sort_keys=True))
