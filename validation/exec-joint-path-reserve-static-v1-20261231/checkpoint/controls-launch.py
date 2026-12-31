from pathlib import Path
import ast,hashlib,json,subprocess,time
root=Path("/home/qq/HeptaKernel-work-532aafcf-20261231/exec-joint-path-static-proof-v1")
source=root/"source/tests/test_disk_init_exec_joint_path_reserve_stack_controls_v1.py"
raw=source.read_bytes();ast.parse(raw,filename=str(source));source.chmod(0o755)
out=root/"controls-attempt-01"
argv=["/usr/bin/python3","-I","-S","-B",str(source),"--evidence-root",str(root/"attempt-01/build"),"--output",str(out)]
row=dict(argv=argv,timeout_seconds=300,started_unix_seconds=time.time(),status="STARTED",test_source=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
(root/"controls-command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
try:
 done=subprocess.run(argv,capture_output=True,timeout=300)
except subprocess.TimeoutExpired as error:
 row.update(status="TIMEOUT",error=repr(error),finished_unix_seconds=time.time())
 for name,data in (("stdout",error.stdout),("stderr",error.stderr)):
  if data is not None:(root/("controls."+name)).write_bytes(data)
 (root/"controls-command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
 raise
for name,data in (("stdout",done.stdout),("stderr",done.stderr)):(root/("controls."+name)).write_bytes(data)
row.update(status="COMPLETED",exit_code=done.returncode,finished_unix_seconds=time.time(),stdout_bytes=len(done.stdout),stderr_bytes=len(done.stderr))
(root/"controls-command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
print(json.dumps(row,sort_keys=True),flush=True)
print(done.stdout.decode(errors="replace"),flush=True)
print(done.stderr.decode(errors="replace"),flush=True)
assert done.returncode==0
