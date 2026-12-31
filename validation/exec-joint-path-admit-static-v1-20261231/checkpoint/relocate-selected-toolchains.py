#!/usr/bin/env python3
"""Copy a fixed admitted selected-toolchain inventory and requalify its location.

Only the 17 named path fields may differ from the fixed original receipt.
All original bytes, helpers, validators, source pins and report remain unchanged.
No compiler, generated object, subject or guest executes.
"""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,os,sys

RECEIPT_PIN=(224567,"99120fca59ebfdf1be58bb146c08bd9adb1e6474c66fc0c1dcd6b3ed1ea58053")
BUILDER_PIN=(43558,"8e4b40b0f12cc8404fb05f30be087b5da3af9b35f7243138bbff7fcb8f0da712")
FIELDS=(
 "qualifications/disjoint/result/directory",
 "qualifications/user-views/result/directory",
 "qualifications/views/result/directory",
 "compilers/core/directory","compilers/core/path",
 "compilers/disjoint/directory","compilers/disjoint/path",
 "compilers/kernel/directory","compilers/kernel/path",
 "compilers/user-views/directory","compilers/user-views/path",
 "compilers/views/directory","compilers/views/path",
 "core_consumer/result/core_binary/path",
 "core_consumer/result/core_original_bootstrap/path",
 "core_consumer/result/views_binary/path",
 "core_consumer/result/views_original_qualification/directory")
def digest(raw):return hashlib.sha256(raw).hexdigest()
def encoded(value):return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
def identity(path):
 raw=path.read_bytes();return dict(path=str(path),bytes=len(raw),sha256=digest(raw))
def slot(value,path):
 names=path.split("/")
 for name in names[:-1]:value=value[name]
 return value,names[-1]
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--source-root",type=Path,required=True)
 parser.add_argument("--original",type=Path,required=True)
 parser.add_argument("--output",type=Path,required=True)
 parser.add_argument("--evidence",type=Path,required=True)
 args=parser.parse_args()
 source,original,output,evidence=(p.absolute() for p in (args.source_root,args.original,args.output,args.evidence))
 assert source==source.resolve(strict=True) and original==original.resolve(strict=True)
 assert output==output.resolve() and evidence==evidence.resolve() and not output.exists() and not evidence.exists()
 assert not output.is_relative_to(original) and not output.is_relative_to(source)
 assert not evidence.is_relative_to(output) and not evidence.is_relative_to(original) and not evidence.is_relative_to(source)
 evidence.mkdir()
 blocked=[]
 def audit(event,arguments):
  if event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","os.posix_spawnp","ctypes.dlopen","ctypes.dlsym","mmap.__new__") or event.startswith("socket."):
   blocked.append(event);raise RuntimeError("Only fixed selected inventory data operations are admitted")
 sys.addaudithook(audit)
 before_raw=(original/"report.json").read_bytes()
 assert (len(before_raw),digest(before_raw))==RECEIPT_PIN
 before=json.loads(before_raw)
 (evidence/"original-receipt.json").write_bytes(before_raw)
 old_output=before["output"]
 assert old_output=="/home/qq/HeptaKernel-work-532aafcf-20261231/static-current-2f614/toolchains"
 builder=source/"tools/build_disk_init_exec_joint_path_admit_static_v1.py"
 raw=builder.read_bytes()
 assert (len(raw),digest(raw))==BUILDER_PIN
 (evidence/"builder.py").write_bytes(raw)
 spec=importlib.util.spec_from_file_location("fixed_admission_relocation_builder",builder)
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 selected=module.capture.selected
 catalog,_=selected.base.load_catalog()
 core=selected.base.checked_json(selected.base.read_regular(selected.CORE_CATALOG,selected.CORE_CATALOG_ID))
 selected.check_sources(catalog,core)
 assert before["status"]=="SELECTED_COMPILERS_ADMITTED" and tuple(before["selected_profiles"])==module.capture.PROFILES
 inventory=before["selected_inventory"]
 selected.base.verify_tree(original,inventory,report_allowed=True)
 selected.base.fresh_output(output)
 output.mkdir(mode=0o700)
 fd=os.open(output,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 report=dict(schema="heptakernel.selected-runtime-toolchain-relocation.v1",status="FAIL",
  output=str(output),selected_profiles=before["selected_profiles"],selected_inventory=inventory,
  source_receipt=identity(original/"report.json"),source_capsule_commit="71ec5cb2954c443e840f3015292c5301bd12c2bb",
  qualified_with=dict(selected=identity(Path(selected.__file__).resolve()),base=identity(selected.BASE)),
  relocation_implementation=identity(Path(__file__).resolve()),compiler_invocations=0,subject_calls=0,
  guest_executions=0,runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance="HOLD")
 try:
  for name,row in inventory.items():
   raw=selected.base.read_regular(original/name,row)
   selected.base.write_member(fd,name,raw,row["mode"])
  selected.base.verify_tree(output,inventory)
  current=selected.qualify(output,catalog,core,list(module.capture.PROFILES))
  expected={key:copy.deepcopy(before[key]) for key in current}
  differences=[]
  for field in FIELDS:
   node,key=slot(expected,field)
   previous=node[key]
   assert isinstance(previous,str) and previous.startswith(old_output+"/")
   replacement=str(output)+previous[len(old_output):]
   actual_node,actual_key=slot(current,field)
   assert actual_node[actual_key]==replacement
   node[key]=replacement
   differences.append(dict(path=field,before=previous,after=replacement))
  assert current==expected and len(differences)==17
  normalized=copy.deepcopy(current)
  for change in differences:
   node,key=slot(normalized,change["path"]);node[key]=change["before"]
  original_result={key:before[key] for key in current}
  original_canonical=encoded(original_result)
  normalized_canonical=encoded(normalized)
  assert original_canonical==normalized_canonical
  (evidence/"original-qualification-canonical.json").write_bytes(original_canonical)
  (evidence/"relocated-qualification-normalized.json").write_bytes(normalized_canonical)
  (evidence/"qualification-path-diff.json").write_bytes(encoded(differences))
  (evidence/"relocated-qualification.json").write_bytes(encoded(current))
  selected.base.verify_tree(output,inventory)
  selected.base.verify_tree(original,inventory,report_allowed=True)
  assert (original/"report.json").read_bytes()==before_raw
  selected.check_sources(catalog,core)
  assert not blocked and not module.FOREIGN_TRANSPORT_ACCESS
  report.update(current,status="SELECTED_COMPILERS_ADMITTED",complete_selected_readback=True,
   original_receipt_and_payload_unchanged=True,exact_location_fields=17,
   all_other_qualification_fields_byte_equal=True,qualification_canonical_sha256=digest(original_canonical),
   unchanged_original_capture_qualification="PENDING_FINAL_READBACK")
 except BaseException as error:
  report["error"]=repr(error);raise
 finally:
  selected.base.write_member(fd,"report.json",encoded(report),0o644)
  os.close(fd)
  (evidence/"relocation-report.json").write_bytes(encoded(report))
 selected.base.verify_tree(output,inventory,report_allowed=True)
 admitted,_,_=module.capture.qualify(output)
 assert admitted["original_receipt_unchanged"] and not blocked
 assert (original/"report.json").read_bytes()==before_raw
 proof=dict(schema="heptakernel.selected-toolchain-relocation-readback.v1",status="PASS",
  complete_selected_payload_files=len(inventory),complete_selected_payload_bytes=sum(row["bytes"] for row in inventory.values()),
  exact_location_fields=17,all_other_qualification_fields_byte_equal=True,
  qualification_canonical_sha256=digest(original_canonical),
  unchanged_original_capture_qualify_pass=True,source_receipt_unchanged=True,
  current_receipt=identity(output/"report.json"),qualification=admitted,
  compiler_invocations=0,subject_executions=0,guest_executions=0,blocked_operations=blocked)
 (evidence/"readback.json").write_bytes(encoded(proof))
 print(json.dumps({key:proof[key] for key in ("status","complete_selected_payload_files","complete_selected_payload_bytes",
  "exact_location_fields","all_other_qualification_fields_byte_equal","unchanged_original_capture_qualify_pass",
  "source_receipt_unchanged","compiler_invocations","subject_executions")},sort_keys=True))
if __name__=="__main__":main()
