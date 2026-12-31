#!/usr/bin/env python3
"""Invoke only the fixed original compiler; never execute a generated object."""
import hashlib,json,os,shutil,subprocess,sys,time
from pathlib import Path
ROOT=Path("/tmp/HeptaKernel-current-mm-retire-apply-532aafcf-v2")
SOURCE=ROOT/"source/src/disk_init_exec_old_mm_retire_apply_v1.hepta"
OUT=ROOT/"compile-01"
COMPILER_SOURCE=Path("/tmp/HeptaKernel-terminal-tables-532aafcf-v2/original-compiler-restored/selected-toolchains/profiles/disjoint/compiler-rebuilt-2")
SOURCE_SHA="8064e3efc1d668106598bea557636e28fc79c2b645195945a4a4805366041c6b"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
sha=lambda b:hashlib.sha256(b).hexdigest()
OUT.mkdir(parents=True,exist_ok=False)
report={"schema":"heptakernel.exec-old-mm-retire-apply.compiler.v1","status":"RUNNING",
 "source_commit":"ab73452b2ea922840167e348075f9277bff19800",
 "source_path":"src/disk_init_exec_old_mm_retire_apply_v1.hepta",
 "source_sha256":SOURCE_SHA,"commands":[],"compiler_launches":0,
 "generated_subject_executions":0,"guest_executions":0,"hia_interpretations":0}
(OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
source=SOURCE.read_bytes()
assert len(source)==39987 and sha(source)==SOURCE_SHA
raw=COMPILER_SOURCE.read_bytes()
assert len(raw)==853923 and sha(raw)==COMPILER_SHA
assert COMPILER_SOURCE.stat().st_mode&0o777==0o755
compiler=OUT/"original-selected-disjoint-compiler"
compiler.write_bytes(raw);compiler.chmod(0o755)
identity={"source_path":str(COMPILER_SOURCE),"owned_copy":str(compiler),"bytes":len(raw),
 "sha256":sha(raw),"mode":"0755","original_capsule_commit":"daa8571e5ba70ca364e7f53d357fcb9f7952687c",
 "original_capsule_path":"validation/exec-joint-path-admit-static-v1-20261231/build-v2/",
 "note":"Exact original compiler bytes; copied without changing any provider/profile/allowlist. Original capsule retains its full payload."}
(OUT/"compiler-identity.json").write_text(json.dumps(identity,indent=2,sort_keys=True)+"\n")
launches=[]
def audit(event,args):
    if event=="subprocess.Popen":
        executable,argv,cwd,environment=args
        assert executable==str(compiler) and list(argv)==[str(compiler)],(event,executable)
        assert cwd==str(OUT) and environment=={"PATH":""}
        launches.append(dict(executable=executable,argv=list(argv),cwd=cwd,environment=environment))
    if event.startswith("ctypes.") or event=="mmap.__new__":
        raise AssertionError("Foreign/native transport is not an allowed compiler operation")
sys.addaudithook(audit)
objects=[]
for index in range(2):
    stem="compile-"+str(index)
    stdin=OUT/(stem+".stdin.hepta");stdin.write_bytes(source)
    argv=[str(compiler)];environment={"PATH":""}
    command={"argv":argv,"cwd":str(OUT),"environment":environment,"timeout_seconds":60,
      "stdin":{"path":str(stdin),"bytes":len(source),"sha256":sha(source)},
      "exit_code":None,"timeout":False}
    (OUT/(stem+".command.json")).write_text(json.dumps(command,indent=2,sort_keys=True)+"\n")
    started=time.monotonic()
    try:
        with stdin.open("rb") as data:
            result=subprocess.run(argv,cwd=str(OUT),env=environment,stdin=data,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,check=False)
        stdout,stderr=result.stdout,result.stderr
        command.update(exit_code=result.returncode,elapsed_seconds=time.monotonic()-started)
    except subprocess.TimeoutExpired as error:
        stdout,stderr=error.stdout or b"",error.stderr or b""
        command.update(timeout=True,elapsed_seconds=time.monotonic()-started)
        (OUT/(stem+".stdout")).write_bytes(stdout);(OUT/(stem+".stderr")).write_bytes(stderr)
        (OUT/(stem+".command.json")).write_text(json.dumps(command,indent=2,sort_keys=True)+"\n")
        report.update(status="FAIL",failed_command=stem,compiler_launches=len(launches))
        report["commands"].append(command)
        (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        raise
    (OUT/(stem+".stdout")).write_bytes(stdout);(OUT/(stem+".stderr")).write_bytes(stderr)
    command["stdout"]={"bytes":len(stdout),"sha256":sha(stdout)}
    command["stderr"]={"bytes":len(stderr),"sha256":sha(stderr)}
    (OUT/(stem+".command.json")).write_text(json.dumps(command,indent=2,sort_keys=True)+"\n")
    report["commands"].append(command);report["compiler_launches"]=len(launches)
    report["audit_launches"]=launches
    if result.returncode!=0 or stderr or not stdout.startswith(b"\x7fELF"):
        report.update(status="FAIL",failed_command=stem)
        (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True));raise SystemExit(1)
    objects.append(stdout)
    (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
assert len(launches)==2 and objects[0]==objects[1]
report.update(status="COMPILED_IDENTICALLY",object_bytes=len(objects[0]),
 object_sha256=sha(objects[0]),complete_graph_stack="UNQUALIFIED",
 runtime_qualified=False,default_runtime_adopted=False)
(OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
