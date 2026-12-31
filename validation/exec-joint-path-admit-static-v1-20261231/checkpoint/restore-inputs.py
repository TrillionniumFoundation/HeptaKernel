from pathlib import Path
import hashlib,json,subprocess,sys,time
root=Path("/tmp/HeptaKernel-joint-admit-static-532aafcf-v1")
interpreter=Path(sys.executable).resolve(strict=True)
commands=[
 ("ai395-18",[str(interpreter),"-I","-S","-B",str(root/"capsules/ai395-18/restore.py"),"--output",str(root/"restored-ai395-18")]),
 ("reserve21",[str(interpreter),"-I","-S","-B",str(root/"capsules/reserve21/restore.py"),"--archive",str(root/"capsules/reserve21/evidence.tar.xz"),"--manifest",str(root/"capsules/reserve21/manifest.json"),"--output",str(root/"restored-reserve21")])]
allowed=[argv for _,argv in commands]
observed=[]
def audit(event,args):
 if event=="subprocess.Popen":
  executable,argv,cwd,env=args
  assert list(argv) in allowed and executable==str(interpreter) and cwd is None and env is None
  observed.append(list(argv))
 elif event in ("os.system","os.exec","os.posix_spawn","ctypes.dlopen"):
  raise RuntimeError("Unadmitted restoration operation")
sys.addaudithook(audit)
receipts=[]
for name,argv in commands:
 prefix=root/"provenance"/("restore-"+name)
 row=dict(argv=argv,started_unix_seconds=time.time(),timeout_seconds=120)
 prefix.with_suffix(".command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
 try:done=subprocess.run(argv,capture_output=True,timeout=120)
 except subprocess.TimeoutExpired as error:
  row.update(status="TIMEOUT",error=repr(error),finished_unix_seconds=time.time())
  for stream,data in (("stdout",error.stdout),("stderr",error.stderr)):
   if data is not None:prefix.with_suffix("."+stream).write_bytes(data)
  prefix.with_suffix(".command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
  raise
 for stream,data in (("stdout",done.stdout),("stderr",done.stderr)):prefix.with_suffix("."+stream).write_bytes(data)
 row.update(status="COMPLETED",exit_code=done.returncode,finished_unix_seconds=time.time(),stdout_bytes=len(done.stdout),stderr_bytes=len(done.stderr))
 prefix.with_suffix(".command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
 print(json.dumps(dict(name=name,exit_code=done.returncode,stdout=done.stdout.decode(),stderr=done.stderr.decode()),sort_keys=True),flush=True)
 assert done.returncode==0
 receipts.append(row)
assert len(observed)==2
report=dict(schema="heptakernel.joint-admission-full-input-restore.v1",status="PASS",commands=receipts,observed_restore_processes=observed,restored_subject_executions=0,compiler_invocations=0,guest_executions=0,qualification_inherited=False)
(root/"provenance/full-restore.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
