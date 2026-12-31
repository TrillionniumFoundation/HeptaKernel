#!/usr/bin/python3
"""Retain the single authorized component invocation and actual terminal streams."""
import hashlib,json,os,signal,subprocess,sys,time,traceback
from pathlib import Path
ROOT=Path("/tmp/heptakernel-a10c-atomic32-core-local-execution-r1")
OUT=ROOT/"outer"
OUT.mkdir(mode=0o700,exist_ok=False)
ARGV=["/usr/bin/python3","-I","-S","-B",str(ROOT/"source/tools/run_linux_atomic32_core_local_v1.py"),
 "--source-root",str(ROOT/"source"),"--source-manifest",str(ROOT/"source-freeze.json"),
 "--provider","/tmp/heptakernel-a10c-cas32-remote-recovery-r3/retained/provider",
 "--output",str(ROOT/"campaign")]
def identity(path):
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
      git_blob_sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def save(name,value):
    path=OUT/name;tmp=path.with_name(path.name+".pending")
    with tmp.open("w") as stream:
        stream.write(json.dumps(value,sort_keys=True,indent=2)+"\n");stream.flush();os.fsync(stream.fileno())
    os.replace(tmp,path)
report=dict(schema="heptakernel.atomic32-local-outer-command.v1",argv=ARGV,cwd=str(ROOT),
 runner=identity(ROOT/"source/tools/run_linux_atomic32_core_local_v1.py"),
 source_freeze=identity(ROOT/"source-freeze.json"),recovery_report=identity(ROOT/"recovery-report.json"),
 recorder=identity(Path(__file__)),launch_attempted=False,started=False,exit_code=None,timed_out=False,
 stdin_policy="DEVNULL",start_new_session=True,timeout_seconds=4500,
 component_counts="UNKNOWN_UNTIL_ORIGINAL_COMPONENT_TERMINAL",
 provider_qualification_requested=False,guest_requested=False)
save("before.json",report)
process=None;began=time.monotonic_ns()
with (OUT/"stdout.bin").open("xb") as stdout,(OUT/"stderr.bin").open("xb") as stderr:
    try:
        report["launch_attempted"]=True;save("execution.json",report)
        process=subprocess.Popen(ARGV,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
        report.update(started=True,pid=process.pid);save("execution.json",report)
        try:
            process.wait(timeout=4500)
        except subprocess.TimeoutExpired:
            report["timed_out"]=True
            os.killpg(process.pid,signal.SIGINT)
            try:process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=10)
        report["exit_code"]=process.returncode
    except BaseException as error:
        report["error"]=repr(error);report["traceback"]=traceback.format_exc()
        if process is not None and process.poll() is None:
            os.killpg(process.pid,signal.SIGINT)
            try:process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=10)
            report["exit_code"]=process.returncode
    finally:
        stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
report.update(duration_monotonic_ns=time.monotonic_ns()-began,
 stdout=identity(OUT/"stdout.bin"),stderr=identity(OUT/"stderr.bin"))
operation=ROOT/"campaign/operation.json"
if operation.is_file():
    report["operation_report"]=identity(operation)
    data=json.loads(operation.read_bytes())
    report["observed_operation_status"]=data.get("status")
    report["observed_operation_phase"]=data.get("phase")
    report["observed_operation_totals"]=data.get("totals")
    if report["exit_code"] is not None and not report["timed_out"]:
        lines=[line for line in (OUT/"stdout.bin").read_bytes().splitlines() if line.strip()]
        if lines:
            try:
                terminal=json.loads(lines[-1])
                expected=dict(status=data["status"],phase=data["phase"],totals=data["totals"],
                  provider_new_compiler_invocations=0,provider_new_native_subject_invocations=0,guest_executions=0)
                if terminal==expected:
                    report["component_counts"]="ORIGINAL_TERMINAL_OBSERVED"
                    report["component_terminal"]=terminal
            except (ValueError,KeyError):
                pass
save("execution.json",report)
print(json.dumps(report,sort_keys=True),flush=True)
raise SystemExit(0 if report["exit_code"]==0 and not report["timed_out"] else 1)
