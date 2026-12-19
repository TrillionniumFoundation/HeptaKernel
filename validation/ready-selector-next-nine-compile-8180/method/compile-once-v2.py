#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""First fixed pairs for nine HIA sources; generated kernel objects remain data."""
import datetime, hashlib, json, os, pathlib, resource, shutil, signal, stat, subprocess, sys, time
ROOT=pathlib.Path("/tmp/heptakernel-8180-next-nine-compile-01")
PLAN={"bytes":5911,"sha256":"225910c6b4cd59d901df7a7c0ec501b328bc99e7ee6574d655fa7c6a7bb379c9","git_blob":"e9fcd0e3505d9695e77fcb419fa55caf3f564cad"}
START=time.monotonic()
WORK_END=START+210
ABS_END=START+240
OWNED_PID=None
CONTROL_SIGNALS={signal.SIGTERM,signal.SIGINT,signal.SIGALRM}
def require(x,m):
    if not x: raise ValueError(m)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read_regular(path,limit=2<<20):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and 0<=st.st_size<=limit,"bounded regular input")
        chunks=[];left=st.st_size
        while left:
            piece=os.read(fd,min(left,1<<20));require(piece,"complete read")
            chunks.append(piece);left-=len(piece)
        require(os.read(fd,1)==b"","no suffix")
        return b"".join(chunks)
    finally: os.close(fd)
def write_new(path,raw,mode=0o600):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    try:
        view=memoryview(raw)
        while view:
            n=os.write(fd,view);require(n>0,"complete write");view=view[n:]
        os.fsync(fd)
    finally: os.close(fd)
    require(read_regular(path,16<<20)==raw,"new file readback")
def encoded(v):
    return (json.dumps(v,indent=2,sort_keys=True)+"\n").encode("ascii")
def save(path,v):
    raw=encoded(v);require(len(raw)<=2<<20,"report bound")
    tmp=path.with_name(path.name+".tmp")
    write_new(tmp,raw);os.replace(tmp,path)
    require(read_regular(path)==raw,"whole report readback")
def checked(row):
    raw=read_regular(row["path"],32<<20)
    require(identity(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")},"fixed input "+row["path"])
    return raw
def alive_in_group(pgid):
    alive=[]
    for d in pathlib.Path("/proc").iterdir():
        if not d.name.isdecimal(): continue
        try:
            raw=(d/"stat").read_bytes();fields=raw[raw.rfind(b")")+2:].split()
            require(len(fields)>3,"whole proc stat")
            if int(fields[2])==pgid and fields[0] not in (b"Z",b"X"): alive.append(int(d.name))
        except FileNotFoundError: pass
        except ProcessLookupError: pass
    return alive
def finish_owned_group(proc,peek):
    global OWNED_PID
    # No wait/poll has reaped this leader, so its PID cannot be reused.
    cut=min(ABS_END,time.monotonic()+10)
    try: os.killpg(proc.pid,signal.SIGKILL)
    except ProcessLookupError: pass
    while peek is None and time.monotonic()<cut:
        peek=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
        if peek is None: time.sleep(0.01)
    require(peek is not None,"original leader terminal")
    active=alive_in_group(proc.pid)
    while active and time.monotonic()<cut:
        time.sleep(0.01);active=alive_in_group(proc.pid)
    require(not active,"owned group has no live members")
    reap_mask=signal.pthread_sigmask(signal.SIG_BLOCK,CONTROL_SIGNALS)
    try:
        rc=proc.wait(timeout=max(0.001,cut-time.monotonic()))
        OWNED_PID=None
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK,reap_mask)
    return {"returncode":rc,"waitid_code":peek.si_code,"waitid_status":peek.si_status,"owned_pid":proc.pid,"no_live_group_members_before_leader_reap":True}
def stop_signal(signum,frame):
    raise InterruptedError("controller signal "+str(signum))
def hard_stop(signum,frame):
    try:
        if OWNED_PID is not None: os.killpg(OWNED_PID,signal.SIGKILL)
    except BaseException: pass
    finally: os._exit(124)
def main():
    global OWNED_PID
    require(sys.platform=="linux" and os.uname().machine=="x86_64" and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize,"isolated Linux x86-64 Python")
    for kind,value in ((resource.RLIMIT_AS,768<<20),(resource.RLIMIT_CPU,240),(resource.RLIMIT_FSIZE,4<<20),(resource.RLIMIT_CORE,0)):
        old,hard=resource.getrlimit(kind);value=value if hard==resource.RLIM_INFINITY else min(value,hard)
        resource.setrlimit(kind,(value,value))
    os.umask(0o077)
    signal.signal(signal.SIGTERM,stop_signal);signal.signal(signal.SIGINT,stop_signal)
    signal.signal(signal.SIGALRM,hard_stop)
    signal.setitimer(signal.ITIMER_REAL,max(0.001,ABS_END-time.monotonic()))
    own_path=pathlib.Path(__file__).resolve(strict=True);own=read_regular(own_path)
    plan_raw=read_regular(ROOT/"compile-plan.json")
    require(identity(plan_raw)==PLAN,"whole fixed plan")
    plan=json.loads(plan_raw)
    require(plan["schema"]=="heptakernel.next-nine-local-compile-plan.v1" and plan["root"]==str(ROOT) and len(plan["modules"])==9,"fixed plan scope")
    require(plan["source_snapshot"]=="2079ec1e15bcb634c6c3a569e22a577464dacace","fixed source snapshot")
    require(plan["work_budget_seconds"]==210 and plan["total_budget_seconds"]==240 and plan["compiler_calls_maximum"]==18 and plan["first_failure_stops"] and not plan["object_execution"],"fixed work contract")
    require(shutil.disk_usage(ROOT).free>=64<<20,"output capacity")
    require(str(pathlib.Path(sys.executable).resolve(strict=True))==plan["interpreter"]["path"],"fixed running interpreter")
    rows=[plan[k] for k in ("interpreter","observer","compiler","candidate_manifest")]+[m["source"] for m in plan["modules"]]
    initial={row["path"]:checked(row) for row in rows}
    manifest=json.loads(initial[plan["candidate_manifest"]["path"]])
    require(sum(m["source"]["bytes"] for m in plan["modules"])==554172,"whole fixed source bytes")
    wanted={m["git_blob"]:m for m in manifest["modules"]}
    for m in plan["modules"]:
        require(m["source"]["git_blob"] in wanted and m["expected_exports"]==["f0"],"fixed module/export")
        require(m["source"]["path"]==str(ROOT/"source-tree/validation/ready-selector-next-nine-source-8180/candidates"/wanted[m["source"]["git_blob"]]["path"]),"fixed staged source path")
    require(not (ROOT/"campaign-started.json").exists(),"no repeat")
    write_new(ROOT/"campaign-started.json",encoded({"plan":PLAN,"method":identity(own),"utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),"planned_compiler_calls":18}))
    pairs=ROOT/"pairs";pairs.mkdir(mode=0o700)
    specs=ROOT/"specs";specs.mkdir(mode=0o700)
    report={"schema":"heptakernel.next-nine-first-compiler-pairs.v1","status":"STARTED","source_snapshot":plan["source_snapshot"],"plan":PLAN,"method":identity(own),"planned_compiler_calls":18,"actual_compiler_calls":None,"verified_complete_pairs":0,"work_seconds":210,"total_seconds":240,"pairs":[],"target_object_executions":0,"native_units":0,"guest_boots":0,"old_producer_replays":0}
    report_path=ROOT/"campaign-report.json";save(report_path,report)
    originals={}
    try:
        for module in plan["modules"]:
            require(time.monotonic()<WORK_END,"global work deadline before next pair")
            name=module["name"];out=pairs/name
            require(not out.exists(),"fresh original pair output")
            spec={"schema":"heptakernel.ready-selector-kernel-module-pair.v1","kind":"kernel_object","compiler":plan["compiler"],"source":module["source"],"expected_exports":["f0"]}
            spec_raw=encoded(spec);sp=specs/(name+".json");write_new(sp,spec_raw)
            argv=[plan["interpreter"]["path"],"-I","-S","-B",plan["observer"]["path"],"--spec",str(sp),"--output",str(out)]
            row={"name":name,"spec":spec,"spec_identity":identity(spec_raw),"argv":argv,"observer_invocations":1,"started_seconds":time.monotonic()-START,"terminal":None,"accepted":False}
            report["pairs"].append(row);save(report_path,report)
            stdout=ROOT/(name+".stdout");stderr=ROOT/(name+".stderr")
            proc=None;peek=None;timed_out=False
            with stdout.open("xb") as so,stderr.open("xb") as se:
                prior_mask=signal.pthread_sigmask(signal.SIG_BLOCK,CONTROL_SIGNALS)
                try:
                    proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=so,stderr=se,cwd=ROOT,env={"PATH":"","LC_ALL":"C"},start_new_session=True)
                    OWNED_PID=proc.pid
                    signal.pthread_sigmask(signal.SIG_SETMASK,prior_mask)
                    row["pid"]=proc.pid;save(report_path,report)
                    while time.monotonic()<WORK_END:
                        peek=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                        if peek is not None: break
                        time.sleep(0.01)
                    timed_out=peek is None
                finally:
                    signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGTERM,signal.SIGINT})
                    try:
                        if proc is not None: row["terminal"]=finish_owned_group(proc,peek)
                    finally:
                        signal.pthread_sigmask(signal.SIG_SETMASK,prior_mask)
                    row["timed_out"]=timed_out
                    row["finished_seconds"]=time.monotonic()-START
                    save(report_path,report)
            so=read_regular(stdout);se=read_regular(stderr)
            row["stdout"]=identity(so);row["stderr"]=identity(se)
            require(not timed_out and row["terminal"]["returncode"]==0 and not se,"original observer success and complete empty stderr")
            raw=read_regular(out/"report.json");pair=json.loads(raw)
            require(pair["status"]=="PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW" and pair["kind"]=="kernel_object","complete pair result")
            require(pair["spec"]==spec and pair["spec_identity"]==identity(spec_raw) and pair["observer"]=={k:plan["observer"][k] for k in ("bytes","sha256","git_blob")},"whole pair input bindings")
            require(pair["actual_compiler_calls"]==2 and pair["identical_outputs"] and pair["complete_inputs_outputs_postchecked"] and len(pair["commands"])==2,"two complete original compiler calls")
            a=read_regular(out/"output-1");b=read_regular(out/"output-2")
            require(a==b and identity(a)==pair["output"],"whole identical new object pair")
            for ordinal,command in enumerate(pair["commands"],1):
                err=read_regular(out/("stderr-"+str(ordinal)))
                require(command["ordinal"]==ordinal and command["returncode"]==0 and not err,"original child success")
                require(command["stdout"]==identity(a) and command["stderr"]==identity(err),"whole child stream identities")
                require(command["stdin"]=={k:module["source"][k] for k in ("bytes","sha256","git_blob")},"whole compiler stdin binding")
            for leaf in ("compiler","input.hepta","observer.py","spec.json","report.json","output-1","output-2","stderr-1","stderr-2"):
                originals[str(out/leaf)]=read_regular(out/leaf)
            require(originals[str(out/"compiler")]==initial[plan["compiler"]["path"]] and originals[str(out/"input.hepta")]==initial[module["source"]["path"]] and originals[str(out/"observer.py")]==initial[plan["observer"]["path"]] and originals[str(out/"spec.json")]==spec_raw,"whole pair copy bytes")
            originals[str(sp)]=spec_raw;originals[str(stdout)]=so;originals[str(stderr)]=se
            row.update(accepted=True,output=identity(a),pair_report=identity(raw))
            report["verified_complete_pairs"]+=1;save(report_path,report)
            print(json.dumps({"pair":name,"status":"ORIGINAL_PAIR_ACCEPTED","output":row["output"],"compiler_calls":2},sort_keys=True),flush=True)
        for path,raw in initial.items():
            require(time.monotonic()<ABS_END,"absolute final readback deadline")
            require(read_regular(path,32<<20)==raw,"fixed input postread")
        for path,raw in originals.items():
            require(time.monotonic()<ABS_END,"absolute originals deadline")
            require(read_regular(path)==raw,"complete original pair data postread")
        require(read_regular(own_path)==own and read_regular(ROOT/"compile-plan.json")==plan_raw,"method and plan postread")
        require(report["verified_complete_pairs"]==9 and len(report["pairs"])==9,"nine accepted pairs")
        report.update(status="ALL_NINE_ORIGINAL_COMPILER_PAIRS_ACCEPTED",actual_compiler_calls=18,all_original_data_postread_equal=True,original_pair_file_count=len(originals),original_pair_file_bytes=sum(map(len,originals.values())),one_set_object_bytes=sum(r["output"]["bytes"] for r in report["pairs"]),elapsed_seconds=time.monotonic()-START)
        require(report["elapsed_seconds"]<240,"absolute campaign deadline")
        save(report_path,report)
        print(json.dumps({"status":report["status"],"verified_complete_pairs":9,"compiler_calls":18,"one_set_object_bytes":report["one_set_object_bytes"],"elapsed_seconds":report["elapsed_seconds"],"target_object_executions":0},sort_keys=True),flush=True)
    except BaseException as error:
        first={"type":type(error).__name__,"message":str(error),"elapsed_seconds":time.monotonic()-START}
        try: print(json.dumps({"first_failure":first},sort_keys=True),file=sys.stderr,flush=True)
        except BaseException: pass
        try: write_new(ROOT/"first-failure.json",encoded(first))
        except BaseException: pass
        report.update(status="FAILED_NO_RETRY",first_failure=first)
        try: save(report_path,report)
        except BaseException: pass
        raise

if __name__=="__main__":
    main()
