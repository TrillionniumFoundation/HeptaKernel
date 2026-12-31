#!/usr/bin/python3
import hashlib,json,os,subprocess,time
from pathlib import Path
root=Path("/tmp/heptakernel-a10c-atomic32-core-local-execution-r1")
out=Path("/tmp/heptakernel-a10c-atomic32-core-local-execution-r1-publication")
out.mkdir(mode=0o700,exist_ok=False)
def identity(path):
 data=path.read_bytes()
 return dict(path=str(path),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
  git_blob_sha1=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest())
argv=["/usr/bin/python3","-I","-S","-B",str(root/"archive-evidence.py")]
raw=(root/"archive-evidence.py").read_bytes()
assert len(raw)==2842 and hashlib.sha256(raw).hexdigest()=="15804a332281161c531e8d9f8fd9f286445b9456680f68c51e0766b35f4a0092"
env={**os.environ,"HIA_PRODUCTION_V3_CI_ROOT":str(root)}
row=dict(schema="heptakernel.atomic32-original-archiver-command.v1",argv=argv,
 environment_override={"HIA_PRODUCTION_V3_CI_ROOT":str(root)},cwd=str(root),
 archiver=identity(root/"archive-evidence.py"),started=False,exit_code=None,
 new_hia_compiler_invocations=0,new_c_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0)
(out/"pack.before.json").write_text(json.dumps(row,sort_keys=True,indent=2)+"\n")
began=time.monotonic_ns()
with (out/"pack.stdout").open("xb") as stdout,(out/"pack.stderr").open("xb") as stderr:
 process=subprocess.Popen(argv,cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr)
 row.update(started=True,pid=process.pid)
 process.wait()
 row["exit_code"]=process.returncode
row.update(duration_monotonic_ns=time.monotonic_ns()-began,stdout=identity(out/"pack.stdout"),stderr=identity(out/"pack.stderr"))
(out/"pack.execution.json").write_text(json.dumps(row,sort_keys=True,indent=2)+"\n")
print(json.dumps(row,sort_keys=True),flush=True)
raise SystemExit(process.returncode)
