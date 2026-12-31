from pathlib import Path
import hashlib,json,subprocess,time
ROOT=Path("/home/qq/HeptaKernel-work-532aafcf-20261231/exec-joint-path-static-proof-v1")
target=ROOT/"source/tools/build_disk_init_exec_joint_path_reserve_static_v1.py"
raw=target.read_bytes()
assert len(raw)==36377 and hashlib.sha256(raw).hexdigest()=="6a7f2c3a9531f04e03bd337294df918a167017672813c919e5d0a1937d3d319e"
out=ROOT/"attempt-01";out.mkdir()
argv=["/usr/bin/python3","-I","-S","-B",str(target),"--toolchain-root","/home/qq/HeptaKernel-work-532aafcf-20261231/static-current-2f614/toolchains","--output",str(out/"build")]
command=dict(argv=argv,timeout_seconds=1800,started_unix_seconds=time.time(),builder_bytes=len(raw),builder_sha256=hashlib.sha256(raw).hexdigest(),status="STARTED",command_completed=False,returncode=None)
def save(): (out/"command.json").write_text(json.dumps(command,indent=2,sort_keys=True)+"\n")
save()
try:
 done=subprocess.run(argv,capture_output=True,timeout=1800)
except subprocess.TimeoutExpired as error:
 command.update(status="TIMEOUT",error=repr(error),finished_unix_seconds=time.time(),available_captured_output_only=True)
 for name,data in (("stdout",error.stdout),("stderr",error.stderr)):
  if data is not None:(out/("builder."+name)).write_bytes(data)
 save();raise
else:
 (out/"builder.stdout").write_bytes(done.stdout);(out/"builder.stderr").write_bytes(done.stderr)
 command.update(status="COMPLETED",command_completed=True,returncode=done.returncode,finished_unix_seconds=time.time(),stdout_bytes=len(done.stdout),stderr_bytes=len(done.stderr))
 save()
 print(json.dumps(command,sort_keys=True),flush=True)
 print(done.stdout.decode(errors="replace"),flush=True)
 print(done.stderr.decode(errors="replace"),flush=True)
 if (out/"build/report.json").exists():
  r=json.loads((out/"build/report.json").read_bytes())
  print(json.dumps({k:r.get(k) for k in ("status","error","compiler_invocations","compiler_launch_requests","complete_source_readback","complete_native_text_and_metadata_bound","subject_calls","runtime_qualified")},sort_keys=True),flush=True)
 raise SystemExit(done.returncode)
