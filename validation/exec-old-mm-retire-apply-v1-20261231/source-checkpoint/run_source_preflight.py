#!/usr/bin/env python3
import hashlib,json,subprocess,sys
from pathlib import Path
root=Path("/tmp/HeptaKernel-current-mm-retire-apply-532aafcf-v1/source")
output=root.parent/"source-preflight-01"
output.mkdir(parents=True,exist_ok=False)
commands=[
 ("python-ast",[sys.executable,"-c","import ast; from pathlib import Path; ast.parse(Path('tools/author_disk_init_exec_old_mm_retire_apply_v1.py').read_bytes()); print('AUTHOR_AST_PASS')"]),
 ("author",[sys.executable,"tools/author_disk_init_exec_old_mm_retire_apply_v1.py"]),
 ("author-check",[sys.executable,"tools/author_disk_init_exec_old_mm_retire_apply_v1.py","--check"])]
report={"schema":"heptakernel.exec-old-mm-retire-apply.source-preflight.v1","status":"RUNNING","commands":[],"compiler_invocations":0,"hia_interpretations":0,"native_subject_executions":0,"guest_executions":0}
(output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
for stem,argv in commands:
    record={"argv":argv,"cwd":str(root),"timeout_seconds":60,"environment":"Inherited operator Python environment; no compiler or target invocation."}
    (output/(stem+".command.json")).write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    try:
        proc=subprocess.run(argv,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=False)
        stdout,stderr,code=proc.stdout,proc.stderr,proc.returncode
        record.update(exit_code=code,timeout=False)
    except subprocess.TimeoutExpired as error:
        stdout,stderr=error.stdout or b"",error.stderr or b""
        record.update(exit_code=None,timeout=True)
        (output/(stem+".stdout")).write_bytes(stdout);(output/(stem+".stderr")).write_bytes(stderr)
        (output/(stem+".command.json")).write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
        report.update(status="FAIL",failed_command=stem);report["commands"].append(record)
        (output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        raise
    for suffix,data in (("stdout",stdout),("stderr",stderr)):
        (output/(stem+"."+suffix)).write_bytes(data)
        record[suffix]={"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    (output/(stem+".command.json")).write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    report["commands"].append(record)
    if code:
        report.update(status="FAIL",failed_command=stem)
        (output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))
        raise SystemExit(code)
report["status"]="SOURCE_PREFLIGHT_PASS"
(output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
