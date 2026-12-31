from pathlib import Path
import hashlib,json,subprocess,sys,time
root=Path("/tmp/HeptaKernel-joint-admit-static-532aafcf-v1")
out=root/"attempt-01";out.mkdir()
builder=root/"source/tools/build_disk_init_exec_joint_path_admit_static_v1.py"
raw=builder.read_bytes()
assert (len(raw),hashlib.sha256(raw).hexdigest())==(43558,"8e4b40b0f12cc8404fb05f30be087b5da3af9b35f7243138bbff7fcb8f0da712")
argv=[sys.executable,"-I","-S","-B",str(builder),"--toolchain-root",str(root/"selected-toolchains"),"--output",str(out/"build")]
row=dict(argv=argv,started_unix_seconds=time.time(),timeout_seconds=1800,returncode=None,status="STARTED",builder_bytes=len(raw),builder_sha256=hashlib.sha256(raw).hexdigest())
(out/"command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
try:
 done=subprocess.run(argv,capture_output=True,timeout=1800)
except subprocess.TimeoutExpired as error:
 row.update(status="TIMEOUT",error=repr(error),finished_unix_seconds=time.time(),available_captured_output_only=True)
 for stream,data in (("stdout",error.stdout),("stderr",error.stderr)):
  if data is not None:(out/("builder."+stream)).write_bytes(data)
 (out/"command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
 raise
for stream,data in (("stdout",done.stdout),("stderr",done.stderr)):(out/("builder."+stream)).write_bytes(data)
row.update(status="COMPLETED",command_completed=True,returncode=done.returncode,finished_unix_seconds=time.time(),stdout_bytes=len(done.stdout),stderr_bytes=len(done.stderr))
(out/"command.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
print(json.dumps(row,sort_keys=True),flush=True)
print(done.stdout.decode(errors="replace"),flush=True)
print(done.stderr.decode(errors="replace"),flush=True)
report=json.loads((out/"build/report.json").read_bytes())
print(json.dumps({key:report.get(key) for key in ("status","error","compiler_invocations","compiler_launch_requests","complete_source_readback","complete_native_text_and_metadata_bound","subject_calls","runtime_qualified")},sort_keys=True),flush=True)
assert done.returncode==0 and report["status"]=="STATIC_LINKED"
assert report["compiler_invocations"]==48 and len(report["objects"])==24
assert report["runtime_qualified"] is False and report["subject_calls"]==0
