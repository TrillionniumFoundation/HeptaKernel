from __future__ import annotations
import base64,copy,hashlib,json,stat,sys
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
p=json.load(sys.stdin)
out=Path("/home/qian-qi/.heptakernel-active-6caa/regular-read-dispatch-native-progress-ledger-r2")
assert not out.exists()
def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
original_readme=p["readme"].encode();original_coverage=Path(p["coverage_path"]).read_bytes()
assert identity(original_readme)["git_blob"]==p["expected_readme"]
assert identity(original_coverage)["git_blob"]==p["expected_coverage"]
original=json.loads(original_coverage);updated=copy.deepcopy(original)
assert original["full_rewrite_complete"] is False and original["inventory_complete"] is False
assert len(original["progress_checkpoints"])==95
evidence={};evidence_docs={}
for name,row in p["evidence"].items():
 raw=row["content"].encode();assert identity(raw)["git_blob"]==row["git_blob"]
 evidence[name]={"path":row["path"],"sha256":identity(raw)["sha256"]}
 evidence_docs[name]=json.loads(raw)
native=evidence_docs["b9_native"]
assert native["status"]=="NATIVE_AND_SAVED_PASS"
assert (native["actual_native_calls"],native["total_dispatch_entry_calls"],native["retained_allocations_flows"],native["retained_calls"],native["isolated_calls"],native["synthetic_observer_controls"])==(1804,1468,17,539,1265,47)
assert (native["declared_native_source_inputs"],native["native_project_read_paths"],native["declared_saved_source_inputs"],native["saved_project_read_paths"])==(366,366,366,366)
assert native["saved_original_returns"]==1804 and native["saved_new_calls"]==native["saved_successful_loads"]==native["saved_loader_attempts"]==0
assert native["native_report"]["sha256"]=="472af31e32f3ebfa6017b4a8850a37a34177dcbf85dda43b88c1d09c8d59313b"
assert native["saved_report"]["sha256"]=="16ec30f4671f818a51b9d030d3f24b1fd038a0250c5574c542dcc2b2e8f4aa1a"
assert native["new_hia_compiles"]==native["new_gate_calls"]==native["new_privileged_calls"]==native["guest_executions"]==0
assert native["default_runtime_adopted"] is False and native["full_linux_acceptance"]=="HOLD"
updated["snapshot"]="native-ext2-routed-read-native-progress-20261222"
for key in ("b8_native","b9_graph","b9_native"):
 updated["progress_checkpoints"].append(dict(base_commit=p["checkpoint_commits"][key],scope=p["scopes"][key],evidence=[evidence[name] for name in p["checkpoint_evidence"][key]]))
changes={}
def add_profile(row,source_paths,evidence_names,description):
 old=copy.deepcopy(row)
 for name in source_paths:
  if name not in row["implementation_paths"]:row["implementation_paths"].append(name)
 for name in evidence_names:
  ev=evidence[name]
  if ev not in row["evidence"]:row["evidence"].append(ev)
 row["verified_subset"]+=" "+description
 assert row["status"]==old["status"]
 return old
for index,row in enumerate(updated["x86_64_syscall_table"]):
 number=str(row["number"])
 if number in p["syscall_updates"]:
  item=p["syscall_updates"][number]
  changes[index]=add_profile(row,item["paths"],item["evidence"],item["description"])
assert len(changes)==2
fs_changes={}
for index,row in enumerate(updated["source_family_obligations"]["fs"]):
 if row["path"]=="fs/ext2":
  fs_changes[index]=add_profile(row,p["fs_update"]["paths"],p["fs_update"]["evidence"],p["fs_update"]["description"])
assert len(fs_changes)==1
inverse=copy.deepcopy(updated)
inverse["snapshot"]=original["snapshot"];inverse["progress_checkpoints"]=original["progress_checkpoints"]
for index,row in changes.items():inverse["x86_64_syscall_table"][index]=row
for index,row in fs_changes.items():inverse["source_family_obligations"]["fs"][index]=row
assert inverse==original
def statuses(doc):
 return dict(syscalls=dict(Counter(x["status"] for x in doc["x86_64_syscall_table"])),
  source_families=dict(Counter(x["status"] for group in doc["source_family_obligations"].values() for x in group)),
  gates=dict(Counter(x["status"] for x in doc["gates"])))
assert statuses(original)==statuses(updated)
old=p["old_section"];new=p["new_section"]
assert "{{" not in new
assert p["readme"].count(old)==1
readme=p["readme"].replace(old,new,1)
assert readme.replace(new,old,1)==p["readme"]
coverage=(json.dumps(updated,indent=2,ensure_ascii=False)+"\n").encode()
assert json.loads(coverage)==updated
out.mkdir(mode=0o700);inputs=out/"original";inputs.mkdir();results=out/"result";results.mkdir()
(inputs/"README.md").write_bytes(original_readme)
(inputs/"coverage.json").write_bytes(original_coverage)
(results/"README.md").write_text(readme)
(results/"coverage.json").write_bytes(coverage)
(out/"driver.py").write_text(p["driver"])
(out/"request-input.json").write_text(json.dumps(p,indent=2,sort_keys=True,ensure_ascii=False)+"\n")
pages=out/"pages";pages.mkdir()
encoded_pages={}
for name,raw in (("README.md",readme.encode()),("coverage.json",coverage)):
 rows=[]
 for offset in range(0,len(raw),45000):
  part=raw[offset:offset+45000];path=pages/(name+".%04d.b64"%len(rows))
  encoded=base64.b64encode(part).decode();path.write_text(encoded)
  rows.append(dict(path=str(path),raw_bytes=len(part),base64_chars=len(encoded)))
 encoded_pages[name]=rows
def bigints(value,path=()):
 if type(value) is int and abs(value)>=(1<<53):return [(path,str(value))]
 if isinstance(value,dict):return [item for key,child in value.items() for item in bigints(child,path+(key,))]
 if isinstance(value,list):return [item for index,child in enumerate(value) for item in bigints(child,path+(index,))]
 return []
before_big=dict(bigints(original));after_big=dict(bigints(updated))
assert all(after_big[path]==number for path,number in before_big.items())
report=dict(schema="heptakernel.regular-read-dispatch-progress-update.v2",status="PASS",
 previous_readme=identity(original_readme),previous_coverage=identity(original_coverage),
 updated_readme=identity(readme.encode()),updated_coverage=identity(coverage),
 statuses=statuses(updated),all_statuses_unchanged=True,all_other_semantics_unchanged=True,
 original_large_integer_count=len(before_big),original_large_integers_unchanged=True,
 added_checkpoints=3,changed_syscall_numbers=sorted(map(int,p["syscall_updates"])),
 changed_source_family="fs/ext2",original_source_checkpoint=p["source_checkpoint"],
 new_compilers=0,new_native_calls=0,new_tests=0,pages=encoded_pages)
(out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
