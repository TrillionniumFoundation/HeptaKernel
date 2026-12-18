from pathlib import Path
import hashlib,json,stat
root=Path("/tmp/heptakernel-reciprocal-8180-01")
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
 a=path.lstat();assert stat.S_ISREG(a.st_mode) and not path.is_symlink() and a.st_nlink==1
 raw=path.read_bytes();b=path.lstat()
 assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
 return raw,{"path":str(path),"mode":stat.S_IMODE(a.st_mode),**identity(raw)}
pre_raw,pre_row=read(root/"reciprocal-compile-preflight.json")
assert identity(pre_raw)["git_blob"]=="6c1d4207f62f22d1be4f029eb1e3eda387e65888"
pre=json.loads(pre_raw)
checked=[]
for row in list(pre["task_inventory_before_receipt"].values())+list(pre["qualification_inventory"].values())+[pre["python"]]:
 raw,actual=read(Path(row["path"]))
 assert all(actual[k]==row[k] for k in ("bytes","sha256","git_blob","mode"))
 checked.append(actual)
assert len(checked)==83
contents={}
for name in ("compile-01/report.json","object-review/report.json","object-review/reciprocal.o.b64","object-review/text.b64","object-review/metadata.b64"):
 raw,row=read(root/name);contents[name]={"identity":identity(raw),"content":raw.decode("utf-8"),"mode":row["mode"]}
inventory=[]
for path in sorted(root.rglob("*")):
 assert not path.is_symlink()
 if path.is_file():
  raw,row=read(path);row["path"]=path.relative_to(root).as_posix();inventory.append(row)
 else:assert path.is_dir()
assert len(inventory)==47
physical=sum(r["bytes"] for r in inventory)+sum(r["bytes"] for r in pre["qualification_inventory"].values())+pre["python"]["bytes"]
assert physical+10*1024*1024+64*1024*1024+1024*1024<=128*1024*1024
result={"schema":"heptakernel.reciprocal-postcompile-saved-input-read.v1","status":"COMPLETE_POST_COMPILE_INPUTS_PRESERVED",
 "root":str(root),"full_checked_inputs":checked,"checked_input_count":len(checked),"whole_preflight_receipt":pre_row,
 "contents":contents,"task_inventory":inventory,"task_files":len(inventory),"task_bytes":sum(r["bytes"] for r in inventory),
 "shared49_bytes":sum(r["bytes"] for r in pre["qualification_inventory"].values()),"python_bytes":pre["python"]["bytes"],"physical_bytes":physical,
 "new_compiler_calls":0,"new_GCC_calls":0,"new_native_calls":0,"new_guest_calls":0}
print(json.dumps(result,sort_keys=True))
