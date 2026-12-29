from pathlib import Path
import hashlib,io,json,stat,sys,tarfile
base=Path("/home/qq/heptakernel-b6dee9659703")
work=base/"historical-frozen-navigation-input-repair-r2";work.mkdir(exist_ok=False)
archive=base/"rbtree-traverse-v1/repo/validation/native-linux-rbtree-traverse-v1-20261228/evidence.tar.xz"
raw=archive.read_bytes()
assert len(raw)==3761740 and hashlib.sha256(raw).hexdigest()=="8d0467f7678f94ba35fec7da68efd47c61de10fbb2cbd4af6dc134c8696bb811"
events=[]
def guard(event,args):
 if event in ("subprocess.Popen","os.system","os.fork","os.forkpty","os.posix_spawn") or event.startswith("os.exec") or event.startswith("os.spawn") or event.startswith("ctypes.") or event.startswith("socket."):
  events.append(event);raise PermissionError("Frozen evidence repair permits no child or native execution")
sys.addaudithook(guard)
def sha(data):return hashlib.sha256(data).hexdigest()
def git(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def snapshot(path):
 if not path.exists():
  assert not path.is_symlink()
  return None
 s=path.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and path.resolve()==path
 data=path.read_bytes();z=path.lstat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
 return dict(bytes=len(data),sha256=sha(data),git_blob=git(data),mode=stat.S_IMODE(z.st_mode),dev=z.st_dev,inode=z.st_ino,mtime_ns=z.st_mtime_ns,ctime_ns=z.st_ctime_ns)
record=dict(schema="heptakernel.frozen-navigation-input-repair.v2",status="FAIL",archive_sha256=sha(raw),restored=[],compiler_calls=0,target_calls=0,guest_calls=0,decoder_calls=0,blocked_mutator_task_resumed=False)
try:
 with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as bundle:
  members=bundle.getmembers();names=[m.name for m in members]
  assert len(set(names))==len(names) and all(m.type==tarfile.REGTYPE for m in members)
  manifest_raw=bundle.extractfile("manifest.json").read()
  assert sha(manifest_raw)=="d0eed85d2e461b1c5dc0df7b2474222b1243559be5caaaa7d42637cdbadc562a"
  manifest=json.loads(manifest_raw);catalog=manifest["files"]
  assert len(catalog)==299
  assert set(names)=={"manifest.json"}|{v["object"] for v in catalog.values()}
  payloads={}
  for row in catalog.values():
   name=row["object"]
   if name not in payloads:payloads[name]=bundle.extractfile(name).read()
   data=payloads[name]
   assert len(data)==row["bytes"] and sha(data)==row["sha256"] and git(data)==row["git_blob"]
  allowed=(base/"rbtree-traverse-v1",base/"toolchains-v2/profiles/core",base/"toolchains-v2/profiles/disjoint")
  before={};missing=[];different=[]
  for name,row in sorted(catalog.items()):
   path=Path(name);assert any(path.is_relative_to(root) for root in allowed) and path.parent.resolve()==path.parent
   info=snapshot(path);before[name]=info
   if info is None:missing.append(name)
   elif any(info[k]!=row[k] for k in ("bytes","sha256","git_blob")):different.append(name)
  systems={}
  for name,row in manifest["system_prerequisites"].items():
   info=snapshot(Path(name));assert info is not None and info["bytes"]==row["bytes"] and info["sha256"]==row["sha256"]
   systems[name]=info
  record.update(logical_files=len(catalog),unique_payloads=len(payloads),before=before,missing_before=missing,different_present=different,system_prerequisites=systems)
  assert not different,"Changed present files are never overwritten"
  for name in missing:
   path=Path(name);row=catalog[name];data=payloads[row["object"]]
   path.parent.mkdir(parents=True,exist_ok=True)
   with path.open("xb") as stream:stream.write(data)
   path.chmod(0o644)
   info=snapshot(path);assert all(info[k]==row[k] for k in ("bytes","sha256","git_blob"))
   record["restored"].append(dict(path=name,**info))
  after={name:snapshot(Path(name)) for name in sorted(catalog)}
  for name,row in catalog.items():
   assert all(after[name][k]==row[k] for k in ("bytes","sha256","git_blob"))
   if before[name] is not None:assert before[name]==after[name]
  sys.path.insert(0,str(base/"rbtree-traverse-v1/repo/tools"))
  import bootstrap_hia_link_disjoint as qualifier
  qualification=qualifier.validate_compiler(base/"toolchains-v2/profiles/disjoint")
  original=json.loads((base/"rbtree-traverse-v1/build-r2/report.json").read_bytes())
  assert qualification==original["compiler_qualification"]
  assert events==[]
  record.update(status="PASS",after=after,all_299_original_file_bytes_match=True,existing_input_identities_unchanged=True,qualification=qualification,qualification_equals_original_build=True,qualifier_python_functions_called=1,forbidden_execution_events=events)
except BaseException as error:
 record["error"]=repr(error);record["forbidden_execution_events"]=events;raise
finally:
 data=(json.dumps(record,indent=2,sort_keys=True)+"\n").encode()
 with (work/"report.json").open("xb") as stream:stream.write(data)
 print(json.dumps(dict(status=record["status"],restored=len(record["restored"]),missing_before=record.get("missing_before",[]),report=str(work/"report.json"),bytes=len(data),sha256=sha(data),compiler_calls=0,target_calls=0,guest_calls=0),sort_keys=True))
