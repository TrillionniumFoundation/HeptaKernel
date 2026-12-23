import copy,difflib,hashlib,json,stat,sys
from collections import Counter
from pathlib import Path
D=json.loads(sys.stdin.buffer.read())
B=Path(D["base"])
assert B==B.resolve() and not B.exists()
B.mkdir()
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def put(name,raw):
 p=B/name;p.write_bytes(raw);return identity(p.read_bytes())
old=D["coverage"].encode()
readme=D["readme"].encode()
assert identity(old)["git_blob"]==D["old_coverage_git"]
assert identity(readme)["git_blob"]==D["old_readme_git"]
put("coverage.before.json",old);put("README.before.md",readme)
put("driver.py",D["driver"].encode())
before=json.loads(old)
ascii_modes=[a for a in (False,True) if (json.dumps(before,indent=2,ensure_ascii=a)+"\n").encode()==old]
assert ascii_modes,"original JSON formatting differs; no rewrite permitted"
ensure_ascii=ascii_modes[0]
after=copy.deepcopy(before)
rows=after["source_family_obligations"]["kernel"]
index=next(i for i,r in enumerate(rows) if r["path"]=="kernel/time")
original_row=copy.deepcopy(rows[index])
assert original_row=={"path":"kernel/time","upstream_tree_sha":"f02784269dd4d118e4da9f375b0ca9298fab63b9","status":"NOT_IMPLEMENTED","implementation_paths":[],"evidence":[]}
rows[index].update(status="IN_PROGRESS",implementation_paths=["src/linux_time64_values_v1.hepta"],evidence=D["evidence"],verified_subset=D["subset"])
after["snapshot"]="native-linux-time64-values-source-object-progress-20261222"
assert len(after["progress_checkpoints"])==99
after["progress_checkpoints"].append({"commit":D["object_commit"],"scope":"December 22 additive Linux time64 supplied-value source, independent model, ordinary object and complete export-stack qualification. "+D["subset"],"evidence":D["evidence"]})
assert after["full_rewrite_complete"] is False and after["inventory_complete"] is False
for key in before:
 if key not in ("snapshot","source_family_obligations","progress_checkpoints"):assert before[key]==after[key],key
for family,prior in before["source_family_obligations"].items():
 for i,row in enumerate(prior):
  if family=="kernel" and i==index:continue
  assert row==after["source_family_obligations"][family][i],(family,i)
assert after["progress_checkpoints"][:-1]==before["progress_checkpoints"]
def numbers(value,path=()):
 out={}
 if isinstance(value,bool):return out
 if isinstance(value,(int,float)):out[path]=value
 elif isinstance(value,dict):
  for k,v in value.items():out.update(numbers(v,path+(k,)))
 elif isinstance(value,list):
  for i,v in enumerate(value):out.update(numbers(v,path+(i,)))
 return out
assert numbers(before)==numbers(after)
assert len(numbers(before))==426
def statuses(value,path=()):
 out={}
 if isinstance(value,dict):
  for k,v in value.items():
   if k=="status":out[path+(k,)]=v
   else:out.update(statuses(v,path+(k,)))
 elif isinstance(value,list):
  for i,v in enumerate(value):out.update(statuses(v,path+(i,)))
 return out
bs,ns=statuses(before),statuses(after)
delta=[{"path":list(p),"before":bs.get(p),"after":ns.get(p)} for p in bs.keys()|ns.keys() if bs.get(p)!=ns.get(p)]
assert delta==[{"path":["source_family_obligations","kernel",index,"status"],"before":"NOT_IMPLEMENTED","after":"IN_PROGRESS"}]
reversed_after=copy.deepcopy(after)
reversed_after["snapshot"]=before["snapshot"]
reversed_after["source_family_obligations"]["kernel"][index]=original_row
reversed_after["progress_checkpoints"].pop()
assert reversed_after==before
assert (json.dumps(reversed_after,indent=2,ensure_ascii=ensure_ascii)+"\n").encode()==old
new=(json.dumps(after,indent=2,ensure_ascii=ensure_ascii)+"\n").encode()
assert json.loads(new)==after
marker=b"## Typed ext2 openat: source, models and ordinary graph"
assert readme.count(marker)==1
new_readme=readme.replace(marker,D["section"].encode()+marker,1)
assert new_readme.replace(D["section"].encode(),b"",1)==readme
def count(rows):return dict(sorted(Counter(r["status"] for r in rows).items()))
counts={"gates":count(after["gates"]),"syscalls":count(after["x86_64_syscall_table"]),"families":count([r for rows in after["source_family_obligations"].values() for r in rows])}
assert counts=={"gates":{"IN_PROGRESS":13,"NOT_IMPLEMENTED":4},"syscalls":{"IN_PROGRESS":41,"NOT_IMPLEMENTED":381},"families":{"IN_PROGRESS":4,"NOT_IMPLEMENTED":343}}
clocks=[r for r in after["x86_64_syscall_table"] if r["number"] in (96,228,229,230)]
assert len(clocks)==4 and all(r["status"]=="NOT_IMPLEMENTED" and r["implementation_paths"]==[] and r["evidence"]==[] for r in clocks)
ids={"coverage":put("coverage.after.json",new),"readme":put("README.after.md",new_readme)}
diffs={}
for label,prior,current in (("coverage",old,new),("README",readme,new_readme)):
 diff="".join(difflib.unified_diff(prior.decode().splitlines(True),current.decode().splitlines(True),fromfile="a/"+("compatibility/coverage.json" if label=="coverage" else "README.md"),tofile="b/"+("compatibility/coverage.json" if label=="coverage" else "README.md")))
 diffs[label]=put(label+".diff",diff.encode())
report={"schema":"heptakernel.time64-partial-family-ledger-review.v1","status":"PASS","base_commit":D["base_commit"],"old_coverage":identity(old),"old_readme":identity(readme),"candidates":ids,"diffs":diffs,"all_prior_numeric_values_exact":True,"prior_numeric_value_count":len(numbers(before)),"all_prior_checkpoints_unchanged":True,"checkpoint_count":len(after["progress_checkpoints"]),"all_prior_unselected_fields_unchanged":True,"all_syscall_rows_unchanged":True,"all_gate_rows_unchanged":True,"exact_reverse_restores_original_bytes":True,"status_changes":delta,"counts":counts,"completion_flags":{"full_rewrite_complete":after["full_rewrite_complete"],"inventory_complete":after["inventory_complete"]},"new_compilers":0,"new_decoders":0,"new_subject_calls":0,"new_guests":0}
put("review.json",(json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
print(json.dumps(report,sort_keys=True))
