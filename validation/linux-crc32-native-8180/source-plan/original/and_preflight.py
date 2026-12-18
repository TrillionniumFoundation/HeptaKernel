from pathlib import Path, PurePosixPath
import hashlib,json,os,stat,sys
ROOT=Path(__file__).resolve().parent
PAYLOAD_ID={"bytes":281447,"sha256":"0479721a26bdb5bede92ee7643bd8212dcb9116cee612970efedd7afe12d52e0","git_blob":"1839014cf625086dad12581e7759bc61ab91f3a3"}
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
 need(ROOT.resolve(strict=True)==ROOT and not ROOT.is_symlink(),"fresh canonical task root")
 need(set(inventory(ROOT))=={"preflight.py","preflight-materials.json"},"preflight root has prior material or prior attempt")
 ROOT.chmod(0o700)
 for name in ("preflight.py","preflight-materials.json"): (ROOT/name).chmod(0o600)
 payload_raw,payload_row=read(ROOT/"preflight-materials.json")
 need(identity(payload_raw)==PAYLOAD_ID,"whole frozen material payload")
 p=json.loads(payload_raw);need(p["root"]==str(ROOT),"fixed root")
 need(not (ROOT/"compile-01").exists() and not (ROOT/"compile-01").is_symlink(),"compile output must be absent")
 qualification_root=Path(p["qualification_root"])
 before_qualification=inventory(qualification_root)
 need(len(before_qualification)==49,"all original restoration files")
 report_raw,report_row=read(qualification_root/"original-views-report.json")
 need(identity(report_raw)==p["qualification"],"original qualification report")
 report=json.loads(report_raw)
 need(report["schema"]=="heptakernel.disk-init-task-owner-compile.v1" and report["status"]=="PASS","original report status")
 need(report["compiler_profile"]=="hepta.hia.program.link-views.v1","original profile")
 need(type(report["identical_empty_PATH_compiles"]) is int and report["identical_empty_PATH_compiles"]==2,"historical two compiles")
 need(report["complete_compiler_inventory_rechecked"] is True,"historical full inventory")
 ordinary={k[len("ordinary/"):]:r for k,r in before_qualification.items() if k.startswith("ordinary/")}
 need(len(ordinary)==43 and set(ordinary)==set(report["compiler_inputs"])==set(report["compiler_snapshots"]),"exact 43 original filenames")
 checks={}
 for name,row in ordinary.items():
  need(fixed_row(row)==fixed_row(report["compiler_inputs"][name])==fixed_row(report["compiler_snapshots"][name]),"original bytes: "+name)
  need(row["mode"]==0o600,"preserved data-copy mode: "+name)
  checks[name]={"actual":row,"original_mode":report["compiler_inputs"][name]["mode"],"snapshot_mode":report["compiler_snapshots"][name]["mode"]}
 compiler_raw,compiler_row=read(Path(p["compiler"]["path"]))
 need(identity(compiler_raw)==fixed_row(p["compiler"]),"exact original compiler")
 for name in ("compiler","compiler-rebuilt-1","compiler-rebuilt-2","compiler-seed"):
  need(fixed_row(ordinary[name])==identity(compiler_raw)==fixed_row(report["compiler_qualification"]["compiler_binaries"][name]),"historical complete identical compiler: "+name)
 need(fixed_row(ordinary["report.json"])==fixed_row(report["compiler_qualification"]["qualification_report"]),"original qualification provenance")
 python_requested=Path("/usr/bin/python3");python=python_requested.resolve(strict=True)
 python_raw,python_row=read(python)
 need(str(python)==p["python"]["path"] and identity(python_raw)==fixed_row(p["python"]),"original interpreter")
 before_task=inventory(ROOT)
 projection=sum(r["bytes"] for r in before_qualification.values())+sum(r["bytes"] for r in before_task.values())+python_row["bytes"]+sum(r["id"]["bytes"] for r in p["files"])+OUTPUT_RESERVE+RECEIPT_RESERVE
 need(projection<=CAP,"whole physical budget before materialization")
 staged={}
 for item in p["files"]:
  relative=PurePosixPath(item["path"])
  need(not relative.is_absolute() and relative.as_posix()==item["path"] and ".." not in relative.parts and "." not in relative.parts,"safe relative material path")
  need(item["path"] not in staged,"duplicate path")
  raw=item["raw"].encode("utf-8");need(identity(raw)==item["id"],"complete frozen material bytes")
  target=ROOT/relative
  need(not target.exists() and not target.is_symlink(),"no overwrite: "+str(target))
  target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  with target.open("xb") as f:f.write(raw)
  target.chmod(0o600)
  actual,row=read(target);need(actual==raw,"staged complete readback")
  staged[item["path"]]=row
 need(len(staged)==32,"exact material count")
 need(fixed_row(staged["source/src/linux_bitmap_and_inplace_words.hepta.in"])==p["source"],"actual source path")
 need(fixed_row(staged["compile_once.py"])==p["method"],"actual unchanged compiler method path")
 need(fixed_row(staged["compile-request.json"])==p["original_request"],"actual unchanged request")
 need(inventory(qualification_root)==before_qualification,"all 49 original files unchanged")
 need(read(python)[0]==python_raw,"interpreter unchanged")
 task=inventory(ROOT)
 need(set(task)==set(staged)|{"preflight.py","preflight-materials.json"},"complete task tree")
 physical=sum(r["bytes"] for r in task.values())+sum(r["bytes"] for r in before_qualification.values())+python_row["bytes"]
 need(physical+OUTPUT_RESERVE+RECEIPT_RESERVE<=CAP,"whole physical budget after materialization")
 result={"schema":"heptakernel.bitmap-and-double-compile-local-preflight.v1","status":"PREPARATION_AND_READONLY_PREFLIGHT_PASS",
  "source_ready":p["source_ready"],"root":str(ROOT),"source":p["source"],"method":p["method"],"original_request":p["original_request"],
  "method_source":read(Path(__file__))[1],"material_payload":payload_row,
  "original_qualification":report_row,"compiler":compiler_row,"python_requested":str(python_requested),"python":python_row,
  "original_43_checks":checks,"qualification_inventory":before_qualification,"task_inventory_before_receipt":task,
  "fresh_compile_output_absent":not (ROOT/"compile-01").exists(),"original_task_missing_after_environment_change":p["old_root_absent_observed"],
  "earlier_C_drafts_retained_in_package_history":True,"final_C_is_materialized":staged["source/tests/linux_bitmap_and_inplace_words_native.c"],
  "charged_roots":{"task":str(ROOT),"qualification":str(qualification_root)},"external_charged_files":[str(python)],
  "budget":{"maximum_total_bytes":CAP,"maximum_member_bytes":FILE_CAP,"pre_receipt_physical_bytes":physical,
   "original_qualification_bytes":sum(r["bytes"] for r in before_qualification.values()),"task_bytes_before_receipt":sum(r["bytes"] for r in task.values()),
   "python_bytes":python_row["bytes"],"compile_output_reserve_bytes":OUTPUT_RESERVE,"receipt_reserve_bytes":RECEIPT_RESERVE,
   "total_with_all_reserves":physical+OUTPUT_RESERVE+RECEIPT_RESERVE,"remaining_bytes_after_all_reserves":CAP-physical-OUTPUT_RESERVE-RECEIPT_RESERVE,
   "same_bytes_at_different_paths_counted_separately":True},
  "exact_inner_argv":["/usr/bin/python3","-I","-S","-B",str(ROOT/"compile_once.py")],"cwd":str(ROOT),
  "subject_status":"NOT_STARTED_AWAITING_ROOT_PREFLIGHT_CONFIRMATION","new_compiler_calls":0,"new_native_calls":0,"new_guest_calls":0,
  "host_scope":"Interpreter executable and original compiler qualification are checked; no dynamic host closure or future execution is asserted."}
 raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
 need(len(raw)<RECEIPT_RESERVE,"receipt allowance")
 receipt=ROOT/"preflight-report.json"
 with receipt.open("xb") as f:f.write(raw)
 receipt.chmod(0o600)
 need(read(receipt)[0]==raw,"complete receipt readback")
 final=inventory(ROOT)
 need(set(final)==set(task)|{"preflight-report.json"},"final complete physical inventory")
 final_bytes=sum(r["bytes"] for r in final.values())+sum(r["bytes"] for r in before_qualification.values())+python_row["bytes"]
 need(final_bytes==physical+len(raw) and final_bytes+OUTPUT_RESERVE<=CAP,"final receipt physical budget")
 need(not (ROOT/"compile-01").exists(),"no compiler output created")
 print(json.dumps({"status":result["status"],"report":read(receipt)[1],"physical_bytes":final_bytes,"physical_files":len(final)+len(before_qualification)+1,"output_reserve_bytes":OUTPUT_RESERVE,"total_with_output_reserve":final_bytes+OUTPUT_RESERVE,"compiler_calls":0},sort_keys=True))
if __name__=="__main__":main()
