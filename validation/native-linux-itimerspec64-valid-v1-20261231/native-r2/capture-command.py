#!/usr/bin/env python3
"""Capture one explicitly requested new qualification command and its terminal process state."""
import hashlib,json,os,signal,stat,subprocess,sys,time,traceback
from pathlib import Path
def identity(path):
    path=Path(path)
    if not path.is_file():return None
    raw=path.read_bytes()
    return {"path":str(path),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),"mode":stat.S_IMODE(path.stat().st_mode)}
def save(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    with path.open("wb") as output:
        output.write(raw);output.flush();os.fsync(output.fileno())
    path.chmod(0o600)
if len(sys.argv)!=2:raise SystemExit("Usage: capture-command.py REQUEST.json")
request_path=Path(sys.argv[1]).resolve(strict=True)
request=json.loads(request_path.read_text())
capture=Path(request["capture"])
capture.mkdir(parents=True,exist_ok=False)
(capture/"tmp").mkdir()
environment={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TMPDIR":str(capture/"tmp")}
record={"schema":"heptakernel.explicit-command-capture.v1","scope":request["scope"],"request":identity(request_path),"controller":identity(__file__),"argv":request["argv"],"cwd":request["cwd"],"environment":environment,"timeout_seconds":request["timeout_seconds"],"stdin":"DEVNULL","start_new_session":True,"interpreter":identity(Path(sys.executable).resolve()),"popen_attempted":False,"started":False,"pid":None,"exit":None,"terminal_observed":False,"process_group_stopped":False,"status":"PREPARING","error":None,"traceback":None,"cleanup_events":[],"signal_events":[],"pending_signals_at_cutoff":[],"stdout":None,"stderr":None}
save(capture/"request.json",request)
save(capture/"process.json",record)
began=time.monotonic_ns();child=None;failure=None;installed={};old_mask=None;phase="preparation"
signals=(signal.SIGINT,signal.SIGTERM)
def interrupted(number,frame):
    record["signal_events"].append({"signal":number,"phase":phase,"monotonic_ns":time.monotonic_ns()})
try:
    for number in signals:
        installed[number]=signal.getsignal(number);signal.signal(number,interrupted)
    with (capture/"stdout").open("xb") as stdout,(capture/"stderr").open("xb") as stderr:
        if record["signal_events"]:raise InterruptedError("Cancelled before launch")
        record["popen_attempted"]=True
        child=subprocess.Popen(request["argv"],cwd=request["cwd"],env=environment,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,start_new_session=True)
        record.update(started=True,pid=child.pid,status="RUNNING")
        save(capture/"process.json",record);phase="wait"
        deadline=time.monotonic()+request["timeout_seconds"]
        while True:
            if record["signal_events"]:raise InterruptedError("Cancellation requested")
            if os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None:break
            if time.monotonic()>=deadline:raise subprocess.TimeoutExpired(request["argv"],request["timeout_seconds"])
            time.sleep(0.02)
except BaseException as error:
    failure=error;record["traceback"]=traceback.format_exc()
finally:
    phase="cleanup"
    if child is not None:
        for attempt in (1,2):
            try:
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                child.wait(timeout=10)
                record["process_group_stopped"]=True
                record["cleanup_events"].append({"attempt":attempt,"stopped":True,"error":None})
                break
            except BaseException as error:
                record["cleanup_events"].append({"attempt":attempt,"stopped":False,"error":repr(error)})
                if failure is None:failure=error
                if child.returncode is not None:break
    try:
        old_mask=signal.pthread_sigmask(signal.SIG_BLOCK,signals)
        record["pending_signals_at_cutoff"]=sorted(set(signal.sigpending())&set(signals))
        if (record["signal_events"] or record["pending_signals_at_cutoff"]) and failure is None:failure=InterruptedError("Cancelled before terminal cutoff")
        record.update(exit=None if child is None else child.returncode,terminal_observed=child is not None and type(child.returncode) is int,elapsed_ns=time.monotonic_ns()-began,error=None if failure is None else repr(failure),stdout=identity(capture/"stdout"),stderr=identity(capture/"stderr"))
        record["status"]="PASS" if failure is None and record["started"] and type(record["pid"]) is int and record["pid"]>0 and record["terminal_observed"] and record["exit"]==0 and record["process_group_stopped"] else "FAIL"
        save(capture/"process.json",record)
    finally:
        for number,handler in installed.items():signal.signal(number,handler)
        if old_mask is not None:signal.pthread_sigmask(signal.SIG_SETMASK,old_mask)
print(json.dumps({"capture":str(capture),"status":record["status"],"pid":record["pid"],"exit":record["exit"],"elapsed_ns":record["elapsed_ns"],"stdout":record["stdout"],"stderr":record["stderr"],"error":record["error"]},sort_keys=True),flush=True)
if failure is not None:raise failure
if record["status"]!="PASS":raise SystemExit(record["exit"] or 1)
