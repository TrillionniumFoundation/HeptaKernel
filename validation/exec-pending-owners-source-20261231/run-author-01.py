#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,subprocess,sys
base=Path("/tmp/HeptaKernel-pending-owners-532aafcf-v1")
source=base/"source";out=base/"author-attempt-01";out.mkdir(parents=True,exist_ok=False)
records=[]
for label,suffix in [("author",[]),("author-check",["--check"])]:
 argv=[sys.executable,"-I","-S","-B",str(source/"tools/author_disk_init_exec_pending_owners_v1.py"),*suffix]
 p=subprocess.run(argv,cwd=source,env={"PATH":""},capture_output=True)
 (out/(label+".stdout")).write_bytes(p.stdout);(out/(label+".stderr")).write_bytes(p.stderr)
 record={"stage":label,"argv":argv,"cwd":str(source),"env":{"PATH":""},"returncode":p.returncode,"stdout_bytes":len(p.stdout),"stdout_sha256":hashlib.sha256(p.stdout).hexdigest(),"stderr_bytes":len(p.stderr),"stderr_sha256":hashlib.sha256(p.stderr).hexdigest()}
 (out/(label+".command.json")).write_text(json.dumps(record,indent=2)+"\n")
 records.append(record)
 if p.returncode:break
report={"records":records,"status":"PASS" if len(records)==2 and all(r["returncode"]==0 for r in records) else "FAIL","compiler_invocations":0,"generated_subject_executions":0,"guest_executions":0}
(out/"summary.json").write_text(json.dumps(report,indent=2)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["status"]=="PASS" else 1)
