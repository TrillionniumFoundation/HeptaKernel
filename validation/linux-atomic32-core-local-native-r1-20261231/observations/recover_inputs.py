#!/usr/bin/python3
import fcntl,hashlib,json,os,shutil,stat,sys
from pathlib import Path
ROOT=Path("/tmp/heptakernel-a10c-atomic32-core-local-execution-r1")
SOURCE=ROOT/"source"
PROVIDER=Path("/tmp/heptakernel-a10c-cas32-remote-recovery-r3/retained/provider")
def identity(path):
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),mode=stat.S_IMODE(path.stat().st_mode),
      sha256=hashlib.sha256(raw).hexdigest(),
      git_blob_sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
freeze=json.loads((ROOT/"source-freeze.json").read_bytes())
files={}
for row in freeze["files"]:
    actual=identity(SOURCE/row["path"])
    if any(actual[k]!=row[k] for k in ("bytes","mode","sha256","git_blob_sha1")):
        raise ValueError("Restored source mismatch: "+row["path"])
    files[row["path"]]=actual
if sorted(files)!=sorted(p.relative_to(SOURCE).as_posix() for p in SOURCE.rglob("*") if p.is_file()):
    raise ValueError("Source inventory")
if Path(sys.executable).resolve()!=Path("/usr/bin/python3").resolve():
    raise ValueError("System Python required")
if not all(hasattr(fcntl,k) for k in ("F_SEAL_SEAL","F_SEAL_SHRINK","F_SEAL_GROW","F_SEAL_WRITE","F_GET_SEALS","F_ADD_SEALS")):
    raise ValueError("memfd constants")
boundary={}
for name,row in freeze["expected_provider"].items():
    actual=identity(PROVIDER/name)
    if any(actual[k]!=row[k] for k in ("bytes","mode","sha256","git_blob_sha1")):
        raise ValueError("Provider boundary identity")
    boundary[name]=actual
total=0;provider_files=0;provider_dirs=0
for path in PROVIDER.rglob("*"):
    state=path.lstat()
    if stat.S_ISREG(state.st_mode):
        total+=state.st_size;provider_files+=1
    elif stat.S_ISDIR(state.st_mode):
        provider_dirs+=1
    else:
        raise ValueError("Provider special file")
space=shutil.disk_usage("/tmp")
reserve=9*total+512*1024*1024
if space.free<reserve:
    raise ValueError("Insufficient local space for retained provider copies and evidence")
if (ROOT/"campaign").exists():
    raise ValueError("Campaign already exists")
report=dict(schema="heptakernel.atomic32-local-execution-input-recovery.v1",status="PASS",
 source_freeze=identity(ROOT/"source-freeze.json"),source_inputs=files,
 exact_git_source_files=len(files),provider_path=str(PROVIDER),provider_boundary=boundary,
 provider_subtree_files=provider_files,provider_subtree_directories=provider_dirs,provider_subtree_bytes=total,
 tmp_space=space._asdict(),reserved_working_space=reserve,python=sys.executable,
 original_provider_unchanged=True,provider_admission_deferred_to_frozen_runner=True,
 new_hia_compiler_invocations=0,new_c_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0)
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
path=ROOT/"recovery-report.json"
with path.open("xb") as stream:stream.write(raw)
print(json.dumps(dict(status="PASS",report=identity(path),free_bytes=space.free,
 provider_subtree_bytes=total,source_files=len(files)),sort_keys=True))
