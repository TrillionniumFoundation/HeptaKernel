#!/usr/bin/env python3
"""Read the original single loader result; correct its interpreter-label parsing."""
import hashlib,json,pathlib,re,stat
root=pathlib.Path("/tmp/heptakernel-8180-caller-loader-local-01")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
oldraw=(root/"report.json").read_bytes(); assert ident(oldraw)["git_blob"]=="18bf20fee9ac1b50367467df7d5c4e2ba406a66b"
old=json.loads(oldraw); raw=(root/"profile.json").read_bytes()
assert ident(raw)["git_blob"]=="865513908306e84e1c70d57ceeabb647cb2297c0"
profile=json.loads(raw); nodes=profile["nodes"]
assert old["actual_command_starts"]==1 and old["exit_code"]==0 and old["process_group_absent"] and not old["timed_out"]
assert old["status"]=="FAIL" and old["error"]=={"type":"AssertionError","message":"/lib64/ld-linux-x86-64.so.2"}
assert old["all_profile_nodes_and_configuration_before"]==old["all_profile_nodes_and_configuration_after"]
out=(root/"stdout").read_bytes(); err=(root/"stderr").read_bytes()
assert ident(out)==old["stdout"] and ident(err)==old["stderr"] and not err
lookup={v["ELF"]["SONAME"]:v for v in nodes.values() if v["ELF"]["SONAME"]}
tool=nodes["/usr/bin/x86_64-linux-gnu-objdump"]
needed=set()
def walk(v):
 for name in v["ELF"]["needed"]:
  if name not in needed: needed.add(name); walk(lookup[name])
walk(tool)
assert len(needed)==8 and "libjansson.so.4" not in needed
resolved={}; vdso=0
for line in out.decode("ascii").splitlines():
 if re.fullmatch(r"\s*linux-vdso\.so\.1 \(0x[0-9a-f]+\)",line): vdso+=1; continue
 m=re.fullmatch(r"\s*([^\s]+) => (/[^\s]+) \(0x[0-9a-f]+\)",line)
 assert m, repr(line)
 name,path=m.groups()
 if name.startswith("/"):
  assert name==tool["ELF"]["interpreter"]
  assert str(pathlib.Path(name).resolve(strict=True))==tool["actual_interpreter_path"]["canonical_path"]
  name=pathlib.Path(name).name
 assert name in needed and name not in resolved
 expected=lookup[name]; canonical=pathlib.Path(path).resolve(strict=True)
 assert str(canonical)==expected["canonical_path"]
 data=canonical.read_bytes(); actual=ident(data)
 assert all(actual[k]==expected[k] for k in actual)
 assert stat.S_IMODE(canonical.stat().st_mode)==expected["mode"]
 resolved[name]={"printed_path":path,"canonical_path":str(canonical),**actual}
assert set(resolved)==needed and vdso==1
for name,value in old["resolved"].items(): assert resolved[name]==value
review={"schema":"heptakernel.root-saved-local-loader-resolution-review.v1",
 "status":"ORIGINAL_SINGLE_METADATA_COMMAND_RESOLUTION_PASS",
 "original_execution_report":ident(oldraw),"original_execution_status":"FAIL",
 "original_failure_scope":"Post-command parser did not recognize the absolute interpreter label on an arrow row; command itself returned0.",
 "exact_parser_correction":"For the one exact PT_INTERP pathname only, use its SONAME after checking its actual canonical path. Every other SONAME/path and row remains exact.",
 "original_source":old["source"],"profile":ident(raw),"stdout":ident(out),"stderr":ident(err),
 "original_metadata_command_starts":1,"original_metadata_exit_code":0,
 "original_process_group_absent":True,"complete_original_before_after_equal":True,
 "resolved":resolved,"vdso_lines":vdso,"extra_captured_not_loaded":"libjansson.so.4",
 "actual_libzstd_identity":lookup["libzstd.so.1"]["git_blob"],
 "historical_libzstd_identity":lookup["libzstd.so.1"]["historical_expected"]["git_blob"],
 "new_loader_or_objdump_invocations":0,"Analyzer_calls":0,"native_or_guest_entries":0,
 "actual_boot101":None,"runtime_qualification":False,"review_method":ident(pathlib.Path(__file__).read_bytes())}
target=root/"saved-resolution-review.json"
with target.open("xb") as f: f.write((json.dumps(review,indent=2,sort_keys=True)+"\n").encode())
target.chmod(0o600)
print(json.dumps({"status":review["status"],"libraries":len(resolved),"new_processes":0,"report":ident(target.read_bytes())}))
