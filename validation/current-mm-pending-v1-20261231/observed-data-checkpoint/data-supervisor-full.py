#!/usr/bin/env python3
import hashlib,json,pathlib,subprocess,sys
base=pathlib.Path("/tmp/HeptaKernel-current-mm-pending-532aafcf-v1")
name=sys.argv[1];smoke=len(sys.argv)>2 and sys.argv[2]=="--smoke"
assert name in ("data-smoke-01","data-full-01")
out=base/(name+"-process");out.mkdir()
argv=[sys.executable,"-I","-S","-B",str(base/"source/tests/test_disk_init_current_mm_pending_source_v1.py"),"--output",str(base/name)]
if smoke:argv.append("--smoke")
record={"argv":argv,"cwd":str(base/"source"),"timeout_seconds":5400,"status":"PENDING"}
(out/"command.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
try:
    result=subprocess.run(argv,cwd=base/"source",stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5400,check=False)
    stdout,stderr=result.stdout,result.stderr
    record.update(status="COMPLETED",returncode=result.returncode)
except subprocess.TimeoutExpired as error:
    stdout,stderr=error.stdout or b"",error.stderr or b""
    record.update(status="TIMEOUT",returncode=None)
for name,raw in (("stdout",stdout),("stderr",stderr)):
    (out/name).write_bytes(raw)
    record[name]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
(out/"command.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
print(json.dumps(record,sort_keys=True),flush=True)
if record["returncode"]!=0:sys.exit(1)
