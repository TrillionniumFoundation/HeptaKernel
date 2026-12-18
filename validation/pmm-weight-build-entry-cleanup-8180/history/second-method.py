#!/usr/bin/env python3
"""Controlled cleanup regression only; never run the original observer or a GCC/HIA/native/guest subject."""
from pathlib import Path
import argparse, hashlib, json, os, signal, stat, subprocess, sys, time, types
CANDIDATE={"bytes":16708,"sha256":"6a8f5e0759d7098efe27655774de137cf5e19d333c7227b9b009b61fd5b3de52","git_blob":"1aae37b2018f7bb33bad9aeefd252db679dd11db"}
HELPER={"bytes":42103,"sha256":"1320d642e5e8582a158260f31e3f52cb0979bc97e6dc60c91b46954676654cbf","git_blob":"e0a8d753d66c4ca8737cff0a16a65a3722fa5f49"}
CASES=("normal","timeout_orphan","budget_orphan","normal_exit_orphan")
def need(v,m):
    if not v:raise AssertionError(m)
def identity(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def serial(v):return (json.dumps(v,indent=2,sort_keys=True)+"\n").encode()
def read(p):
    s=p.lstat();need(stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_size<=67108864,"ordinary bounded data")
    return p.read_bytes()
def write(p,b):
    with p.open("xb") as f:f.write(b)
    p.chmod(0o600);need(read(p)==b,"whole write")
def load_source(p,expected,name):
    raw=read(p);need(identity(raw)==expected,"exact "+name)
    mod=types.ModuleType(name);mod.__file__=str(p)
    exec(compile(raw,str(p),"exec"),mod.__dict__)
    return mod
def child_text(marker,exit_parent):
    return ("import os,signal,time\np=os.fork()\nif p==0:\n"
      " os.setsid();signal.signal(signal.SIGALRM,lambda *_:os._exit(0));signal.alarm(12)\n"
      " fd=os.open("+repr(str(marker))+",os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)\n"
      " while True:\n  os.write(fd,b'x');time.sleep(0.02)\n"
      "while not os.path.exists("+repr(str(marker))+"):time.sleep(0.001)\n"
      +("os._exit(0)\n" if exit_parent else "time.sleep(12)\n"))
def worker(a):
    c=load_source(a.source,CANDIDATE,"controlled_candidate")
    h=load_source(a.helper,HELPER,"controlled_original_support")
    owner=c.begin_child_ownership()
    need(not a.output.exists(),"fresh worker");a.output.mkdir(parents=True,mode=0o700)
    h.ROOT=a.output;h.INPUTS={};h.TOOLS=[];h.EXPANDED_TAR_CHARGE=0;h.OWN_ROOT=True;h.QUIESCENT=True
    h.REPORT={"commands":[]};(a.output/"native/tmp").mkdir(parents=True)
    marker=a.output/"native/owned-writer.txt"
    script=a.output/"controlled-child.py"
    write(script,("pass\n" if a.case=="normal" else child_text(marker,a.case=="normal_exit_orphan")).encode())
    original_budget=h.budget;fault=[False];error=None
    if a.case=="budget_orphan":
        def reject_once(pending=0):
            if marker.exists() and not fault[0]:
                fault[0]=True
                raise RuntimeError("controlled outer budget refusal")
            return original_budget(pending)
        h.budget=reject_once
    invoke_started=time.monotonic()
    try:
        h.invoke("controlled-python",[sys.executable,"-I","-S","-B",str(script)],
                 0.35 if a.case=="timeout_orphan" else 2,1048576)
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc)}
    finally:
        h.budget=original_budget
        old_flag=h.QUIESCENT
        before=c.owned_child_pids(os.getpid())
        observed_at=time.monotonic()
        before_marker=identity(read(marker)) if marker.exists() else None
        closure=c.close_owned_descendants(owner)
        after=c.owned_child_pids(os.getpid())
        observation={"schema":"heptakernel.pmm-wrapper-controlled-cleanup-observation.v1",
          "case":a.case,"owner":owner,"candidate":CANDIDATE,"original_helper":HELPER,
          "legacy_quiescent":old_flag,"actual_owned_children_before_cleanup":before,
          "actual_owned_children_after_cleanup":after,"closure":closure,
          "elapsed_before_cleanup":round(observed_at-invoke_started,6),
          "elapsed_after_cleanup":round(time.monotonic()-invoke_started,6),
          "marker_before_cleanup":before_marker,"original_exception":error,
          "original_command_receipts":h.REPORT["commands"],
          "fixture_self_exit_seconds":12,"original_subject_calls":0}
        write(a.output/"cleanup-observation.json",serial(observation))
    need(closure["closed"] is True and not after,"all descendants terminated and reaped")
    if a.case=="normal":
        need(error is None and not before and not closure["signals"] and not closure["reaped"],"normal path unchanged")
    else:
        need(before,"actual owned orphan must be observed before cleanup")
        need(closure["signals"] and closure["reaped"] and closure["seconds"]<2,"actual bounded pidfd kill and wait")
        need(all(r["pidfd_and_parent_verified"] for r in closure["signals"]),"no unrelated PID signal")
        first=read(marker);time.sleep(0.05);need(read(marker)==first,"no surviving writer")
        if a.case=="normal_exit_orphan":need(error is None,"original leader returned zero")
        elif a.case=="timeout_orphan":need(error and "deadline" in error["message"],"original timeout reproduced")
        else:need(error and error["message"]=="controlled outer budget refusal","outer budget refusal reproduced")
    try:os.waitpid(-1,os.WNOHANG)
    except ChildProcessError:pass
    else:raise AssertionError("ECHILD required")
    foreign=c.close_owned_descendants({"owner_pid":os.getpid()+100000,"subreaper_enabled":True})
    unknown=c.close_owned_descendants(None)
    need(not foreign["closed"] and not foreign["signals"] and not foreign["reaped"],"foreign owner has no action")
    need(not unknown["closed"] and not unknown["signals"] and not unknown["reaped"],"unknown ownership has no action")
    result={"schema":"heptakernel.pmm-wrapper-controlled-case.v1","status":"PASS","case":a.case,
      "candidate":CANDIDATE,"original_helper":HELPER,"original_invoke_body_unchanged":True,
      "legacy_quiescent":old_flag,"actual_owned_children_before_cleanup":before,"closure":closure,
      "original_exception":error,"original_command_receipts":h.REPORT["commands"],
      "foreign_owner_negative_control":foreign,"unknown_owner_negative_control":unknown,
      "original_observer_GCC_HIA_native_guest_calls":0}
    write(a.output/"case.json",serial(result))
    return 0
def controller(a):
    c=load_source(a.source,CANDIDATE,"controlled_parent")
    owner=c.begin_child_ownership()
    need(not a.output.exists(),"fresh complete test suite")
    a.output.mkdir(parents=True,mode=0o700)
    rows=[];executions=[]
    for case in CASES:
        case_root=a.output/case
        argv=[sys.executable,"-I","-S","-B",str(Path(__file__).resolve()),
          "--source",str(a.source),"--helper",str(a.helper),"--output",str(case_root),"--case",case]
        out=a.output/(case+".stdout");err=a.output/(case+".stderr")
        process=None;started=time.monotonic()
        try:
            with out.open("xb") as stdout,err.open("xb") as stderr:
                process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                   start_new_session=True,close_fds=True,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
                code=process.wait(timeout=20)
        except BaseException:
            if process is not None:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                process.wait(timeout=5)
            c.close_owned_descendants(owner)
            raise
        closed=c.close_owned_descendants(owner)
        execution={"case":case,"argv":argv,"exit_code":code,
          "seconds":round(time.monotonic()-started,6),"stdout":identity(read(out)),
          "stderr":identity(read(err)),"parent_closure":closed}
        write(a.output/(case+".execution.json"),serial(execution))
        executions.append(execution)
        need(closed["closed"] and not closed["signals"] and not closed["reaped"],"worker itself left no children")
        need(code==0,"controlled child regression failed")
        row=json.loads(read(case_root/"case.json"));need(row["status"]=="PASS","complete case")
        rows.append(row)
    files=[]
    for p in sorted(a.output.rglob("*")):
        need(not p.is_symlink(),"ordinary files only")
        if p.is_dir():continue
        files.append({"path":p.relative_to(a.output).as_posix(),"mode":stat.S_IMODE(p.stat().st_mode),**identity(read(p))})
    inputs={a.source.resolve(),a.helper.resolve(),Path(__file__).resolve(),Path(sys.executable).resolve()}
    charge=sum(r["bytes"] for r in files)+sum(len(read(p)) for p in inputs)
    need(charge+1048576<=134217728,"complete test physical budget")
    result={"schema":"heptakernel.pmm-weight-wrapper-subreaper-regression.v1","status":"PASS",
      "source":CANDIDATE,"method":identity(read(Path(__file__))),"original_helper":HELPER,
      "cases":rows,"executions":executions,"files":files,"physical_bytes_before_report":charge,
      "maximum_total_bytes":134217728,"wrapper_main_or_stage_called":False,
      "original_invoke_body_unchanged":True,"budget_fault_only_test_callback":True,
      "real_observer_GCC_HIA_native_guest_calls":0}
    write(a.output/"report.json",serial(result))
    print(json.dumps({"status":"PASS","cases":len(rows),"report":identity(read(a.output/"report.json")),
      "real_subject_calls":0},sort_keys=True))
    return 0
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--helper",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--case",choices=CASES)
    a=parser.parse_args();a.source=a.source.resolve(strict=True);a.helper=a.helper.resolve(strict=True)
    a.output=a.output.absolute();os.umask(0o077)
    return worker(a) if a.case else controller(a)
if __name__=="__main__":
    raise SystemExit(main())
