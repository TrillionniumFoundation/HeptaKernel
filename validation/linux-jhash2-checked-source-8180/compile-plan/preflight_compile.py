from pathlib import Path, PurePosixPath
import hashlib,json,os,stat,sys
ROOT=Path(__file__).resolve().parent
PAYLOAD_ID={"bytes":12533,"sha256":"0f063e3a2581ce6ff22c635741f5bde90c5f29f92921f744356a7859a3b3405a","git_blob":"c5eb26524035b42e80c3702ca35acabd579fbe62"}
CAP=128*1024*1024
FILE_CAP=64*1024*1024
OUTPUT_RESERVE=10*1024*1024
RECEIPT_RESERVE=1024*1024
def need(ok,message):
 if not ok: raise ValueError(message)
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def fixed_row(row):
 return {k:row[k] for k in ("bytes","sha256","git_blob")}
def read(path):
 before=path.lstat()
 need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and before.st_nlink==1,"regular single-link file: "+str(path))
 need(before.st_size<=FILE_CAP,"file cap: "+str(path))
 raw=path.read_bytes();after=path.lstat()
 need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"changed during full read: "+str(path))
 return raw,{"path":str(path),"canonical_path":str(path.resolve(strict=True)),"mode":stat.S_IMODE(before.st_mode),"device":before.st_dev,"inode":before.st_ino,**identity(raw)}
def inventory(root):
 need(root.resolve(strict=True)==root and root.is_dir() and not root.is_symlink(),"canonical directory: "+str(root))
 rows={}
 for path in sorted(root.rglob("*")):
  st=path.lstat()
  need(not path.is_symlink(),"symlink in input tree")
  if stat.S_ISREG(st.st_mode):
   raw,row=read(path);rows[path.relative_to(root).as_posix()]=row
  else: need(stat.S_ISDIR(st.st_mode),"special input file")
 return rows
def main():
 os.umask(0o077)
 need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,"isolated data-only invocation")
 need(ROOT.resolve(strict=True)==ROOT and not ROOT.is_symlink(),"canonical task root")
 payload_raw,payload_row=read(ROOT/"compile-preflight-inputs.json")
 need(identity(payload_raw)==PAYLOAD_ID,"whole frozen preflight input descriptor")
 p=json.loads(payload_raw);need(p["root"]==str(ROOT),"fixed root")
 need(not (ROOT/"compile-01").exists() and not (ROOT/"compile-01").is_symlink(),"fresh compile output absent")
 need(not (ROOT/"jhash2-checked-compile-preflight.json").exists() and not (ROOT/"jhash2-checked-compile-preflight.json").is_symlink(),"fresh preflight receipt absent")
 task_before=inventory(ROOT)
 expected={item["path"]:item for item in p["files"]}
 need(len(expected)==len(p["files"])==32,"20 frozen source roles, materializer and receipt, six fixed helper/reference inputs and four admission files")
 need(set(task_before)==set(expected)|{"preflight_compile.py","compile-preflight-inputs.json"},"complete initial task tree")
 for name,item in expected.items():
  relative=PurePosixPath(name)
  need(not relative.is_absolute() and relative.as_posix()==name and ".." not in relative.parts and "." not in relative.parts,"safe material path")
  need(fixed_row(task_before[name])==item["id"] and task_before[name]["mode"]==item["mode"],"complete fixed task bytes and mode: "+name)
 need(fixed_row(task_before["source/src/linux_jhash2_checked.hepta.in"])==fixed_row(p["source"]),"exact HIA source")
 need(fixed_row(task_before["compile_once.py"])==fixed_row(p["method"]),"exact compile method")
 need(fixed_row(task_before["compile-request.json"])==p["request"],"exact request")
 qualification_root=Path(p["qualification_root"])
 recovery_parent=Path(p["qualification_recovery_root"])
 need(qualification_root.parent==recovery_parent and qualification_root.name=="original49","fixed recovered49 location")
 need(ROOT!=recovery_parent and ROOT not in recovery_parent.parents and recovery_parent not in ROOT.parents,"disjoint task and complete recovery parent")
 recovery_inventory=inventory(recovery_parent)
 original=inventory(qualification_root);need(len(original)==49,"complete 49 restored original files")
 for name,row in original.items():
  need(recovery_inventory["original49/"+name]==row,"all49 are physically included in the complete charged recovery parent")
 recovery_raw,recovery_row=read(recovery_parent/"recovery-report.json")
 need(identity(recovery_raw)==fixed_row(p["qualification_recovery_receipt"]),"whole fixed recovered-copy receipt")
 need(read(ROOT/"inputs/original49-recovery.json")[0]==recovery_raw,"preserved receipt copy is exact")
 recovery=json.loads(recovery_raw)
 need(recovery["schema"]=="heptakernel.qualification-recovered-new-scene.v1" and recovery["status"]=="PASS","actual data recovery status")
 need(recovery["new_root"]==str(qualification_root) and recovery["old_scene"]["root"]==p["historical_qualification_root"],"new scene and retained historical root")
 need(recovery["reference"]==fixed_row(p["original49_reference"]),"recovery binds the whole historical49 reference")
 for key in ("compiler_calls","GCC_calls","native_calls","guest_calls","historical_files_executed"):
  need(type(recovery[key]) is int and recovery[key]==0,"no subject qualification invented by recovery")
 qualification_reference_raw,qualification_reference_row=read(ROOT/"inputs/original49-reference.json")
 need(identity(qualification_reference_raw)==fixed_row(p["original49_reference"]),"complete original49 saved reference")
 qualification_reference=json.loads(qualification_reference_raw)
 fixed49={row["path"]:row for row in qualification_reference["files"]}
 need(qualification_reference["root"]==p["historical_qualification_root"] and qualification_reference["count"]==len(fixed49)==len(qualification_reference["files"])==49,"exact historical original49 reference root/count")
 restored49={row["path"]:row for row in recovery["selected49"]}
 need(len(recovery["selected49"])==len(restored49)==49 and restored49==fixed49,"complete new-copy map equals historical49 identities and modes")
 need(set(original)==set(fixed49),"complete fixed49 original paths")
 for name,row in original.items():
  need(fixed_row(row)==fixed_row(fixed49[name]) and row["mode"]==fixed49[name]["mode"],"complete fixed49 bytes and mode: "+name)
 need(sum(row["bytes"] for row in original.values())==qualification_reference["bytes"]==9995714,"complete fixed49 byte sum")
 report_raw,report_row=read(qualification_root/"original-views-report.json")
 need(identity(report_raw)==fixed_row(p["qualification"]),"full original qualification report")
 report=json.loads(report_raw)
 need(report["schema"]=="heptakernel.disk-init-task-owner-compile.v1" and report["status"]=="PASS","original qualification schema/status")
 need(report["compiler_profile"]=="hepta.hia.program.link-views.v1","original profile")
 need(type(report["identical_empty_PATH_compiles"]) is int and report["identical_empty_PATH_compiles"]==2,"original double compile evidence")
 need(report["complete_compiler_inventory_rechecked"] is True,"original whole compiler inventory")
 ordinary={k[len("ordinary/"):]:r for k,r in original.items() if k.startswith("ordinary/")}
 need(len(ordinary)==43 and set(ordinary)==set(report["compiler_inputs"])==set(report["compiler_snapshots"]),"exact 43 original files")
 checks={}
 for name,row in ordinary.items():
  need(fixed_row(row)==fixed_row(report["compiler_inputs"][name])==fixed_row(report["compiler_snapshots"][name]),"full original compiler input: "+name)
  need(row["mode"]==0o600,"original restored data-copy mode")
  checks[name]={"actual":row,"original_mode":report["compiler_inputs"][name]["mode"],"snapshot_mode":report["compiler_snapshots"][name]["mode"]}
 compiler_raw,compiler_row=read(Path(p["compiler"]["path"]))
 need(identity(compiler_raw)==fixed_row(p["compiler"]),"fixed original compiler bytes")
 for name in ("compiler","compiler-rebuilt-1","compiler-rebuilt-2","compiler-seed"):
  need(fixed_row(ordinary[name])==identity(compiler_raw)==fixed_row(report["compiler_qualification"]["compiler_binaries"][name]),"four identical qualified compiler copies")
 need(fixed_row(ordinary["report.json"])==fixed_row(report["compiler_qualification"]["qualification_report"]),"complete original qualification provenance")
 python=Path("/usr/bin/python3").resolve(strict=True);python_raw,python_row=read(python)
 need(str(python)==p["python"]["path"] and identity(python_raw)==fixed_row(p["python"]),"fixed interpreter whole bytes")
 need(python_row["mode"]==p["python"]["mode"],"fixed interpreter mode")
 physical=sum(row["bytes"] for row in task_before.values())+sum(row["bytes"] for row in recovery_inventory.values())+python_row["bytes"]
 need(physical+OUTPUT_RESERVE+RECEIPT_RESERVE<=CAP,"whole original/task/Python budget with output and receipt reserves")
 need(inventory(ROOT)==task_before and inventory(qualification_root)==original and inventory(recovery_parent)==recovery_inventory and read(python)[0]==python_raw,"all admitted inputs and complete charged recovery parent unchanged")
 result={"schema":"heptakernel.jhash2-checked-double-compile-local-preflight.v1","status":"READONLY_PREFLIGHT_PASS_SUBJECT_NOT_STARTED",
  "root":str(ROOT),"source_input_catalog":p["source_input_catalog"],"method_source":read(Path(__file__))[1],"input_descriptor":payload_row,
  "source":p["source"],"compile_method":p["method"],"exact_request":p["request"],"compiler":compiler_row,"python":python_row,
  "original_qualification_report":report_row,"original_43_checks":checks,"qualification_inventory":original,"task_inventory_before_receipt":task_before,
  "recovery_parent_inventory":recovery_inventory,"recovery_receipt":recovery_row,"qualification_scene":"Exact new data copies, not continuity of the missing historical scene.",
  "original49_reference":qualification_reference_row,"complete49_fixed_identity_and_mode_checks":True,
  "fresh_compile_output_absent":True,"existing_source_files_preserved":20,"original_qualification_files":49,
  "charged_roots":{"task":str(ROOT),"complete_qualification_recovery_parent":str(recovery_parent)},"external_charged_files":[str(python)],
  "budget":{"maximum_total_bytes":CAP,"maximum_member_bytes":FILE_CAP,"physical_before_receipt":physical,
   "physical_files_before_receipt":len(task_before)+len(recovery_inventory)+1,"compile_output_reserve_bytes":OUTPUT_RESERVE,"receipt_reserve_bytes":RECEIPT_RESERVE,
   "total_with_reserves":physical+OUTPUT_RESERVE+RECEIPT_RESERVE,"scope":"Complete known physical files and admission allowances, not a realtime filesystem quota or full dynamic SDK closure."},
  "exact_inner_argv":["/usr/bin/python3","-I","-S","-B",str(ROOT/"compile_once.py")],"cwd":str(ROOT),
  "new_compiler_calls":0,"new_GCC_calls":0,"new_native_calls":0,"new_guest_calls":0,
  "subject_status":"NOT_STARTED_AWAITING_ROOT_EXACT_LAUNCH_CONFIRMATION",
  "process_scope":"Future original compiler method has direct-child120s timeout/kill/wait only; no nested-child or enclosing total-wall proof is introduced."}
 raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode();need(len(raw)<=RECEIPT_RESERVE,"receipt bound")
 receipt=ROOT/"jhash2-checked-compile-preflight.json"
 with receipt.open("xb") as f:f.write(raw)
 receipt.chmod(0o600);need(read(receipt)[0]==raw,"full preflight receipt readback")
 final=inventory(ROOT)
 need(set(final)==set(task_before)|{"jhash2-checked-compile-preflight.json"},"complete final tree")
 need(sum(x["bytes"] for x in final.values())+sum(x["bytes"] for x in recovery_inventory.values())+python_row["bytes"]==physical+len(raw),"full final physical arithmetic")
 need(physical+len(raw)+OUTPUT_RESERVE<=CAP,"complete final physical plus output reserve")
 need(not (ROOT/"compile-01").exists(),"no compiler output created")
 print(json.dumps({"status":result["status"],"report":read(receipt)[1],"physical_files":len(final)+len(recovery_inventory)+1,
  "physical_bytes":physical+len(raw),"output_reserve_bytes":OUTPUT_RESERVE,"total_with_output_reserve":physical+len(raw)+OUTPUT_RESERVE,"compiler_calls":0},sort_keys=True))
if __name__=="__main__":main()
