#!/usr/bin/env python3
"""Static whole-source checks and finite pure symbol-map controls; no subject."""
import ast,copy,hashlib,json,os,resource,signal
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-boot101-third-saved-review-02")
OLD=Path("/tmp/heptakernel-8180-boot101-third-saved-review-01")
SAVED=Path("/workspace/scratch/8180d1087e74/boot101-original-zip-custody-03/saved")
resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648));resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864));signal.alarm(60)
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
pairs=[
("context",OLD/"sources/tools/build_disk_init_vm_account_caller_context_elf32.py.in",ROOT/"sources/tools/build_disk_init_vm_account_caller_context_elf32_symbols.py.in"),
("encloser",OLD/"sources/tools/review_vm_account_saved_callers_elf32.py.in",ROOT/"sources/tools/review_vm_account_saved_callers_elf32_symbols.py.in"),
("observer",ROOT/"static-inputs/observer-old.py.txt",ROOT/"static-inputs/observer-new.py.txt"),
("reader",OLD/"sources/tools/review_vm_account_boot101_elf32_saved_bytes.py.in",ROOT/"sources/tools/review_vm_account_boot101_elf32_symbols_saved_bytes.py.in")]
relations=[]
for role,a,b in pairs:
 left,right=a.read_bytes(),b.read_bytes();la,ra=ast.parse(left),ast.parse(right)
 defs=lambda raw,tree:{n.name:ast.get_source_segment(raw.decode(),n) for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
 ld,rd=defs(left,la),defs(right,ra);assert set(ld)==set(rd)
 changed=[n for n in ld if ld[n]!=rd[n]]
 assert changed==(["repeat_original_byte_bindings"] if role=="context" else [])
 assert left.count(b"ACTUAL_BINDING = None\n")==right.count(b"ACTUAL_BINDING = None\n")==1
 relations.append({"role":role,"baseline":identity(left),"candidate":identity(right),"definition_count":len(ld),"changed_definitions":changed,"unchanged_complete_definitions":len(ld)-len(changed)})
 if role=="context":
  fn=rd["repeat_original_byte_bindings"]
  assert 'parsed = [helpers["elf"]["elf"](raw) for raw in (linked_raw, boot32_raw)]' in fn
  assert 'helpers["native"]["bind_symbol_views"](parsed[0], parsed[1])' in fn
p=ROOT/"sources/tools/review_vm_account_saved_callers_elf32_symbols.py.in"
raw=p.read_bytes();assert identity(raw)["git_blob"]=="5ee81a51b28766681c3a0fdea1b5f26e40858716"
namespace={"__name__":"_pure_symbol_gate_controls","__file__":str(p),"__package__":None}
exec(compile(raw,str(p),"exec",dont_inherit=True),namespace)
loaded=namespace["load_sources"](ROOT/"sources",OLD/"tool/objdump.snapshot")
assert loaded["core"]["ACTUAL_BINDING"] is None and loaded["context_template"]["ACTUAL_BINDING"] is None
elf=loaded["helpers"]["elf"]["namespace"]["elf"];gate=loaded["helpers"]["native"]["namespace"]["bind_symbol_views"]
raw64=(SAVED/"run/products/guest.elf").read_bytes();raw32=(SAVED/"run/products/guest32.elf").read_bytes()
views=[elf(raw64),elf(raw32)];assert [v["bits"] for v in views]==[64,32] and all(type(v) is dict for v in views)
gate(*views)
cases=[]
changes=[("HIGH64-value",0,"HIGH_ALIAS","value",1),("HIGH32-value",1,"HIGH_ALIAS","value",1),
("HIGH64-info",0,"HIGH_ALIAS","info",16),("HIGH32-info",1,"HIGH_ALIAS","info",16),
("HIGH64-other",0,"HIGH_ALIAS","other",1),("HIGH32-other",1,"HIGH_ALIAS","other",1),
("HIGH64-section",0,"HIGH_ALIAS","section",1),("HIGH32-section",1,"HIGH_ALIAS","section",1),
("HIGH64-size",0,"HIGH_ALIAS","size",1),("HIGH32-size",1,"HIGH_ALIAS","size",1),
("ordinary-value",1,"_start","value",views[1]["symbols"]["_start"]["value"]+1),
("ordinary-size",1,"_start","size",views[1]["symbols"]["_start"]["size"]+1),
("ordinary-info",1,"_start","info",views[1]["symbols"]["_start"]["info"]^1),
("ordinary-other",1,"_start","other",views[1]["symbols"]["_start"]["other"]^1),
("ordinary-section",1,"_start","section",views[1]["symbols"]["_start"]["section"]+1)]
for name,side,symbol,field,value in changes:
 pair=[{"symbols":copy.deepcopy(v["symbols"])} for v in views];pair[side]["symbols"][symbol][field]=value
 try:gate(*pair)
 except ValueError as error:cases.append({"name":name,"status":"REJECTED","error":str(error)})
 else:raise AssertionError(name+" accepted")
for name,side in [("missing-HIGH64",0),("missing-HIGH32",1)]:
 pair=[{"symbols":copy.deepcopy(v["symbols"])} for v in views];del pair[side]["symbols"]["HIGH_ALIAS"]
 try:gate(*pair)
 except ValueError as error:cases.append({"name":name,"status":"REJECTED","error":str(error)})
 else:raise AssertionError(name+" accepted")
assert len(cases)==17
for p,raw in [(SAVED/"run/products/guest.elf",raw64),(SAVED/"run/products/guest32.elf",raw32)]:assert p.read_bytes()==raw
out={"schema":"heptakernel.boot101-caller-symbol-gate-static-and-finite-data-checks.v1","status":"PASS","source_relations":relations,"unchanged_complete_definitions":sum(x["unchanged_complete_definitions"] for x in relations),"actual_view_classes":[64,32],"actual_view_types":["dict","dict"],"symbols_in_each_view":[len(v["symbols"]) for v in views],"images":[identity(raw64),identity(raw32)],"high64":views[0]["symbols"]["HIGH_ALIAS"],"high32":views[1]["symbols"]["HIGH_ALIAS"],"positive_symbol_gate":1,"finite_negative_symbol_map_controls":cases,"scope":"Pure source/ELF-parser/symbol-map controls only; no original proof, command or guest. Not a replacement for full175 saved review.","original_subject_calls":0}
p=ROOT/"checks";p.mkdir(mode=0o700)
raw=(json.dumps(out,sort_keys=True,indent=2)+"\n").encode()
with (p/"report.json").open("xb") as f:os.chmod(p/"report.json",0o600);f.write(raw);f.flush();os.fsync(f.fileno())
print(json.dumps({"status":"PASS","report":identity(raw),"negative_controls":len(cases),"definitions_unchanged":out["unchanged_complete_definitions"]},sort_keys=True))
