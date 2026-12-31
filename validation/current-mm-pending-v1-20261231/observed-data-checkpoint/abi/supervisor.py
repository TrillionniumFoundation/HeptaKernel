#!/usr/bin/env python3
import hashlib,json,pathlib,subprocess,sys
base=pathlib.Path("/tmp/HeptaKernel-current-mm-pending-532aafcf-v1")
out=base/"abi-readback-01-process";out.mkdir()
argv=[sys.executable,"-I","-S","-B",str(base/"readonly_pending_abi.py")]
record={"argv":argv,"cwd":str(base),"timeout_seconds":60,"status":"PENDING"}
(out/"command.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
try:
    result=subprocess.run(argv,cwd=base,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=False)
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
