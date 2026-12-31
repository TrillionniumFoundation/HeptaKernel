import hashlib,json,pathlib,subprocess,sys
base=pathlib.Path("/tmp/HeptaKernel-joint-admit-532aafcf-v2")
dest=base/"process-restoration-v1";dest.mkdir()
argv=[sys.executable,"-I","-S","-B",str(base/"source/validation/exec-joint-path-admit-v1-20261231/completed-source-data/restore_capsule_v1.py"),"--verify-only"]
record={"argv":argv,"cwd":str(base),"timeout_seconds":120,"status":"PENDING","native_subject_executions":0,"guest_executions":0}
(dest/"command.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
try:
    result=subprocess.run(argv,cwd=base,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,check=False)
    record.update(status="COMPLETED",returncode=result.returncode);stdout,stderr=result.stdout,result.stderr
except subprocess.TimeoutExpired as error:
    record.update(status="TIMEOUT",returncode=None);stdout,stderr=error.stdout or b"",error.stderr or b""
for name,raw in (("stdout",stdout),("stderr",stderr)):(dest/name).write_bytes(raw)
record["streams"]={name:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()} for name,raw in (("stdout",stdout),("stderr",stderr))}
(dest/"command.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
print(json.dumps(record,sort_keys=True))
print(stdout.decode(errors="replace"))
print(stderr.decode(errors="replace"),file=sys.stderr)
sys.exit(record["returncode"] if record["returncode"] is not None else 124)
