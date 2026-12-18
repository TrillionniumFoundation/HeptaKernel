from pathlib import Path
import ast,hashlib,json,stat
ROOT=Path("/tmp/heptakernel-crc32-8180-01")
PINS=json.loads(r'''{"payload":{"bytes":6740,"sha256":"159a0b4b9ecd76633071840f9f1e331a42caab87e6afb520db537bb75d2eae40","git_blob":"b176f2818e21f97b12d0a3e79c06e3b4259668b5"},"preflight":{"bytes":8703,"sha256":"2f554aed1bd9e3dfea8001a2ccdb6993838ec093e3e29b9544ffce6698184a50","git_blob":"99c25edc1aab982ac94677798c75a8cd20a8974a"}}''')
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
def read(p):
 a=p.lstat();assert stat.S_ISREG(a.st_mode) and not p.is_symlink() and a.st_nlink==1 and a.st_size<=64*1024*1024
 b=p.read_bytes();z=p.lstat()
 assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
 return b,{"path":str(p),"mode":stat.S_IMODE(a.st_mode),**identity(b)}
def tree(root):
 assert root.resolve(strict=True)==root and not root.is_symlink()
 rows={}
 for p in sorted(root.rglob("*")):
  assert not p.is_symlink()
  if p.is_file():rows[p.relative_to(root).as_posix()]=read(p)[1]
  else:assert p.is_dir()
 return rows
def fixed(r):return {k:r[k] for k in ("bytes","sha256","git_blob")}
praw,prow=read(ROOT/"compile-preflight-inputs.json");assert identity(praw)==PINS["payload"]
p=json.loads(praw);assert p["root"]==str(ROOT)
task=tree(ROOT);expected={x["path"]:x for x in p["files"]}
assert len(expected)==16 and set(task)==set(expected)|{"preflight_compile.py","compile-preflight-inputs.json"}
for name,item in expected.items():assert fixed(task[name])==item["id"] and task[name]["mode"]==item["mode"]
assert fixed(task["preflight_compile.py"])==PINS["preflight"]
parsed={}
for name in ("compile_once.py","preflight_compile.py"):
 source=read(ROOT/name)[0];module=ast.parse(source,filename=str(ROOT/name))
 parsed[name]={"source":identity(source),"top_level_definitions":[x.name for x in module.body if isinstance(x,(ast.FunctionDef,ast.ClassDef))]}
assert not (ROOT/"compile-01").exists() and not (ROOT/"compile-01").is_symlink()
assert not (ROOT/"crc-compile-preflight.json").exists()
qual=Path(p["qualification_root"]);qin=tree(qual);assert len(qin)==49
qraw,qrow=read(qual/"original-views-report.json");assert identity(qraw)==fixed(p["qualification"])
q=json.loads(qraw)
assert q["status"]=="PASS" and q["schema"]=="heptakernel.disk-init-task-owner-compile.v1" and q["compiler_profile"]=="hepta.hia.program.link-views.v1"
assert type(q["identical_empty_PATH_compiles"]) is int and q["identical_empty_PATH_compiles"]==2 and q["complete_compiler_inventory_rechecked"] is True
ordinary={name[9:]:row for name,row in qin.items() if name.startswith("ordinary/")}
assert len(ordinary)==43 and set(ordinary)==set(q["compiler_inputs"])==set(q["compiler_snapshots"])
for name,row in ordinary.items():assert fixed(row)==fixed(q["compiler_inputs"][name])==fixed(q["compiler_snapshots"][name]) and row["mode"]==0o600
craw,crow=read(Path(p["compiler"]["path"]));assert identity(craw)==fixed(p["compiler"])
for name in ("compiler","compiler-rebuilt-1","compiler-rebuilt-2","compiler-seed"):
 assert fixed(ordinary[name])==identity(craw)==fixed(q["compiler_qualification"]["compiler_binaries"][name])
assert fixed(ordinary["report.json"])==fixed(q["compiler_qualification"]["qualification_report"])
python=Path("/usr/bin/python3").resolve(strict=True);pyraw,pyrow=read(python)
assert str(python)==p["python"]["path"] and identity(pyraw)==fixed(p["python"])
physical=sum(x["bytes"] for x in task.values())+sum(x["bytes"] for x in qin.values())+pyrow["bytes"]
assert physical+10*1024*1024+1024*1024<=128*1024*1024
assert tree(ROOT)==task and tree(qual)==qin and read(python)[0]==pyraw
print(json.dumps({"schema":"heptakernel.crc32-staged-source-input-review.v1","status":"STAGED_SOURCE_SYNTAX_AND_ORIGINAL_INPUTS_PASS",
 "root":str(ROOT),"task_inventory":task,"qualification_inventory":qin,"source_files":13,"staged_method_request_relation_files":3,
 "parsed_sources":parsed,"compiler":crow,"qualification_report":qrow,"python":pyrow,
 "budget":{"charged_roots":[str(ROOT),str(qual)],"external_charged_files":[str(python)],"physical_files":len(task)+len(qin)+1,
 "physical_bytes":physical,"compile_output_reserve_bytes":10*1024*1024,"preflight_receipt_reserve_bytes":1024*1024,
 "total_with_reserves":physical+11*1024*1024,"maximum_bytes":128*1024*1024},
 "fresh_compile_output_absent":True,"original_43_bytes_modes_qualification_and_four_compilers_match":True,
 "preflight_method_body_invocations":0,"compiler_method_body_invocations":0,"new_HIA_compiler_calls":0,"new_GCC_calls":0,"new_native_calls":0,"new_guest_calls":0},indent=2,sort_keys=True))
