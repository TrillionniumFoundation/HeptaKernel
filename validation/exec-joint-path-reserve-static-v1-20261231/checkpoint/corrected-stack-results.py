from pathlib import Path
import ast,hashlib,json,subprocess,time
ROOT=Path("/home/qq/HeptaKernel-work-532aafcf-20261231/exec-joint-path-static-proof-v1")
target=ROOT/"source/tools/check_disk_init_exec_joint_path_reserve_stack_v1.py"
raw=target.read_bytes();assert len(raw)==59020
ast.parse(raw,filename=str(target));target.chmod(0o755)
identity=dict(path=str(target),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=0o755)
(ROOT/"checker-sourcecheck-fixed.json").write_text(json.dumps(identity,indent=2,sort_keys=True)+"\n")
out=ROOT/"stack-attempt-02";out.mkdir()
commands=[]
for capacity in (65536,262144):
 destination=out/("stack-"+str(capacity))
 argv=["/usr/bin/python3","-I","-S","-B",str(target),"--evidence-root",str(ROOT/"attempt-01/build"),"--output",str(destination),"--candidate-bytes",str(capacity)]
 row=dict(argv=argv,candidate_bytes=capacity,timeout_seconds=180,started_unix_seconds=time.time(),checker=identity,status="STARTED",returncode=None)
 commands.append(row);(out/"commands.json").write_text(json.dumps(commands,indent=2,sort_keys=True)+"\n")
 try:
  done=subprocess.run(argv,capture_output=True,timeout=180)
 except subprocess.TimeoutExpired as error:
  row.update(status="TIMEOUT",error=repr(error),finished_unix_seconds=time.time(),available_captured_output_only=True)
  for name,data in (("stdout",error.stdout),("stderr",error.stderr)):
   if data is not None:(out/("stack-"+str(capacity)+"."+name)).write_bytes(data)
  (out/"commands.json").write_text(json.dumps(commands,indent=2,sort_keys=True)+"\n")
  raise
 (out/("stack-"+str(capacity)+".stdout")).write_bytes(done.stdout)
 (out/("stack-"+str(capacity)+".stderr")).write_bytes(done.stderr)
 row.update(status="COMPLETED",command_completed=True,returncode=done.returncode,finished_unix_seconds=time.time(),stdout_bytes=len(done.stdout),stderr_bytes=len(done.stderr))
 (out/"commands.json").write_text(json.dumps(commands,indent=2,sort_keys=True)+"\n")
 report=json.loads((destination/"report.json").read_bytes())
 print(json.dumps(dict(candidate_bytes=capacity,returncode=done.returncode,status=report["status"],error=report.get("error"),maximum_invocation_bytes=report.get("maximum_invocation_bytes"),required_stack_bytes=report.get("required_stack_bytes"),functions=report.get("all_export_reachable_functions"),native_instructions=report.get("all_export_reachable_instructions"),public_exports=len(report.get("public_exports",[])),stderr=done.stderr.decode(errors="replace")),sort_keys=True),flush=True)
 assert (done.returncode,report["status"]) in ((0,"STATIC_STACK_PASS"),(1,"MARGIN_INSUFFICIENT"))
 assert report["complete_input_readback"] is True and report["runtime_qualified"] is False and report["default_runtime_adopted"] is False
print(json.dumps(dict(status="PASS",checker=identity,candidate_runs=2,subject_executions=0),sort_keys=True))
