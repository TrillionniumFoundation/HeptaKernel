from pathlib import Path
import hashlib,json,stat,sys
base=Path("/home/qq/heptakernel-b6dee9659703")
out=base/"historical-toolchain-original-path-repair-r1"
out.mkdir(exist_ok=False)
recovery=base/"historical-toolchain-records-recovery-r1/receipt.json"
raw_receipt=recovery.read_bytes()
assert hashlib.sha256(raw_receipt).hexdigest()=="856c3b251b71334140778f076ff46db198ba154b1b53cc336f53d0a355e23106"
prior=json.loads(raw_receipt);events=[]
def guard(event,args):
 if event in ("subprocess.Popen","os.system","os.fork","os.forkpty","os.posix_spawn") or event.startswith("os.exec") or event.startswith("os.spawn") or event.startswith("ctypes.") or event.startswith("socket."):
  events.append(event);raise PermissionError("Historical file restoration permits no native or child execution")
sys.addaudithook(guard)
def snapshot(path):
 s=path.lstat()
 assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and path.resolve()==path
 raw=path.read_bytes();z=path.lstat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=stat.S_IMODE(z.st_mode),dev=z.st_dev,inode=z.st_ino,mtime_ns=z.st_mtime_ns,ctime_ns=z.st_ctime_ns),raw
compiler_paths=[Path(path) for path,row in prior["shared_after"].items() if row["exists"]]
before={str(path):snapshot(path)[0] for path in compiler_paths}
for path,row in before.items():
 assert row["bytes"]==prior["shared_after"][path]["bytes"] and row["sha256"]==prior["shared_after"][path]["sha256"]
record=dict(schema="heptakernel.historical-toolchain-original-path-repair.v1",status="FAIL",recovery_receipt_sha256=hashlib.sha256(raw_receipt).hexdigest(),restored=[],preexisting_equal=[],compiler_before=before,compiler_calls=0,target_calls=0,guest_calls=0,decoder_calls=0,blocked_mutator_task_resumed=False)
try:
 for _,row in sorted(prior["records"].items()):
  source=Path(row["destination"]);dest=Path(row["original_path"])
  assert source.is_relative_to(base/"historical-toolchain-records-recovery-r1/records")
  assert dest.is_relative_to(base/"toolchains-v2/profiles/disjoint") and dest.parent.resolve()==dest.parent
  source_info,raw=snapshot(source)
  assert len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["sha256"]
  assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["git_blob"]
  if dest.exists():
   info,existing=snapshot(dest);assert existing==raw,"Existing different file must not be overwritten"
   record["preexisting_equal"].append(info);continue
  dest.parent.mkdir(parents=True,exist_ok=True)
  with dest.open("xb") as stream:stream.write(raw)
  dest.chmod(0o644)
  info,copied=snapshot(dest);assert copied==raw
  record["restored"].append(dict(source=str(source),git_blob=row["git_blob"],**info))
 after={str(path):snapshot(path)[0] for path in compiler_paths}
 assert after==before
 sys.path.insert(0,str(base/"rbtree-traverse-v1/repo/tools"))
 import bootstrap_hia_link_disjoint as qualifier
 qualification=qualifier.validate_compiler(base/"toolchains-v2/profiles/disjoint")
 frozen=json.loads((base/"rbtree-traverse-v1/build-r2/report.json").read_bytes())
 assert qualification==frozen["compiler_qualification"]
 assert events==[]
 record.update(status="PASS",compiler_after=after,compiler_bytes_and_identities_unchanged=True,qualification=qualification,qualification_equals_original_build=True,qualifier_python_functions_called=1,forbidden_execution_events=events,shared_profile_original_inputs_available=True)
except BaseException as error:
 record["error"]=repr(error);record["forbidden_execution_events"]=events;raise
finally:
 data=(json.dumps(record,indent=2,sort_keys=True)+"\n").encode()
 with (out/"report.json").open("xb") as stream:stream.write(data)
 print(json.dumps(dict(status=record["status"],restored=len(record["restored"]),preexisting_equal=len(record["preexisting_equal"]),report=str(out/"report.json"),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),compiler_calls=0,target_calls=0,guest_calls=0),sort_keys=True))
