#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One frozen GCC/native suffix recovery, reusing preserved original objects and complete failed evidence."""
from pathlib import Path, PurePosixPath
import base64,ctypes,gzip,hashlib,io,json,os,resource,signal,subprocess,sys,tarfile,termios,time,traceback,types
PAYLOAD={"bytes":2803977,"sha256":"1cfc38bb916c2564866e23429dee18ebd160a91052138acc8450231908865076","git_blob":"8c85ee50135dbf31cf0c47337aa48d1748ec4a17"}
PLAN={"bytes":25534,"sha256":"2ca4aaba0ee170d8275cad669eaf5b0e7e80e32f465e07a5aa660c52642be438","git_blob":"1d36434c17c22cddd64fde2f09663686e55592cb"}
ROOT=Path("/tmp/heptakernel-8180-bitmap-empty-full-native-recovery-02")
def identity(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
        "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def need(ok,message):
    if not ok: raise ValueError(message)
def owned_child_pids(owner_pid, deadline=None):
    if os.getpid() != owner_pid:
        raise RuntimeError("child ownership belongs to the original wrapper process")
    self_stat = Path("/proc/self/stat").read_text(encoding="ascii")
    if int(self_stat.split(" ", 1)[0]) != owner_pid:
        raise RuntimeError("procfs PID namespace agrees with the wrapper")
    scan_deadline = time.monotonic() + 1
    if deadline is not None:
        scan_deadline = min(scan_deadline, deadline)
    pids = set()
    tasks = sorted(Path("/proc/self/task").iterdir())
    if len(tasks) > 256:
        raise RuntimeError("bounded task inventory")
    for task in tasks:
        if time.monotonic() >= scan_deadline:
            raise TimeoutError("bounded direct-child inventory")
        if not task.name.isdecimal():
            raise RuntimeError("unexpected task identifier")
        try:
            words = (task / "children").read_text(encoding="ascii").split()
        except FileNotFoundError:
            continue
        if any(not word.isdecimal() or int(word) <= 0 for word in words):
            raise RuntimeError("malformed direct-child inventory")
        pids.update(map(int, words))
    # Some procfs implementations omit adopted children from task/children.
    # Read only numeric PID identity/PPID records. Signalling still requires
    # the separate pidfd and two stable PPID/start-time checks below.
    processes = sorted(path for path in Path("/proc").iterdir() if path.name.isdecimal())
    if len(processes) > 4096:
        raise RuntimeError("bounded numeric process inventory")
    for process in processes:
        if time.monotonic() >= scan_deadline:
            raise TimeoutError("bounded direct-child inventory")
        try:
            raw = (process / "stat").read_text(encoding="ascii")
        except (FileNotFoundError, ProcessLookupError):
            continue
        fields = raw[raw.rfind(")") + 2:].split()
        if raw.split(" ", 1)[0] != process.name or len(fields) < 20:
            raise RuntimeError("complete numeric process identity")
        if int(fields[1]) == owner_pid:
            pids.add(int(process.name))
    if len(pids) > 256:
        raise RuntimeError("bounded owned-child inventory")
    return sorted(pids)


def begin_child_ownership():
    owner = os.getpid()
    if not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise RuntimeError("Linux subreaper and pidfd ownership are required")
    if owned_child_pids(owner):
        raise RuntimeError("the dedicated wrapper must start without existing children")
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    previous = ctypes.c_int()
    if prctl(37, ctypes.addressof(previous), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_GET_CHILD_SUBREAPER")
    if previous.value != 0:
        raise RuntimeError("fresh dedicated wrapper subreaper state")
    if prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
    current = ctypes.c_int()
    if prctl(37, ctypes.addressof(current), 0, 0, 0) != 0 or current.value != 1:
        raise RuntimeError("subreaper enablement was not confirmed")
    return {"owner_pid": owner, "previous_subreaper": previous.value,
            "subreaper_enabled": True, "initial_children": []}


def close_owned_descendants(ownership, timeout_seconds=10):
    result = {"closed": False, "status": "CLOSURE_UNKNOWN", "scope": "only direct children of this dedicated subreaper",
              "deadline_seconds": timeout_seconds, "signals": [], "reaped": [],
              "system_wide_process_name_matching": False}
    if not isinstance(ownership, dict) or ownership.get("subreaper_enabled") is not True:
        result["error"] = "no confirmed child ownership"
        return result
    owner = ownership.get("owner_pid")
    if type(owner) is not int or owner != os.getpid():
        result["error"] = "ownership is not this wrapper process"
        return result
    result["owner_pid"] = owner
    started = time.monotonic()
    deadline = started + timeout_seconds
    observed = set()
    empty_rounds = 0
    try:
        if not (0 < timeout_seconds <= 10):
            raise RuntimeError("bounded cleanup deadline")
        while time.monotonic() < deadline:
            no_waitable_children = False
            while True:
                try:
                    pid, status = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    no_waitable_children = True
                    break
                if pid == 0:
                    break
                result["reaped"].append({"pid": pid, "wait_status": status,
                                         "exit_code": os.waitstatus_to_exitcode(status)})
                if len(result["reaped"]) > 256:
                    raise RuntimeError("bounded owned-child receipt")
            pids = owned_child_pids(owner, deadline)
            if not pids and no_waitable_children:
                empty_rounds += 1
                if empty_rounds == 2:
                    result["closed"] = True
                    result["status"] = "ALL_OWNED_CHILDREN_TERMINATED_AND_REAPED"
                    break
                time.sleep(0.01)
                continue
            empty_rounds = 0
            for pid in pids:
                if time.monotonic() >= deadline:
                    raise TimeoutError("owned descendant cleanup deadline")
                fd = None
                try:
                    stat_path = Path("/proc") / str(pid) / "stat"
                    before = stat_path.read_text(encoding="ascii")
                    tail = before[before.rfind(")") + 2:].split()
                    if len(tail) < 20 or int(tail[1]) != owner:
                        raise RuntimeError("child is not owned by this wrapper")
                    start_ticks = int(tail[19])
                    key = (pid, start_ticks)
                    observed.add(key)
                    if len(observed) > 256:
                        raise RuntimeError("bounded owned-child identity set")
                    fd = os.pidfd_open(pid, 0)
                    after = stat_path.read_text(encoding="ascii")
                    after_tail = after[after.rfind(")") + 2:].split()
                    if len(after_tail) < 20 or int(after_tail[1]) != owner or int(after_tail[19]) != start_ticks:
                        raise RuntimeError("stable direct-child identity around pidfd open")
                    if not any(row["pid"] == pid and row["start_ticks"] == start_ticks
                               for row in result["signals"]):
                        signal.pidfd_send_signal(fd, signal.SIGKILL, None, 0)
                        result["signals"].append({"pid": pid, "start_ticks": start_ticks,
                                                  "signal": int(signal.SIGKILL),
                                                  "pidfd_and_parent_verified": True})
                except (FileNotFoundError, ProcessLookupError):
                    pass
                finally:
                    if fd is not None:
                        os.close(fd)
            time.sleep(0.01)
        if not result["closed"]:
            raise TimeoutError("owned descendants did not all terminate and reap")
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        result["status"] = "CLOSURE_UNKNOWN"
    result["seconds"] = round(time.monotonic() - started, 6)
    return result


def wrapper_stop_signal(signum, _frame):
    raise InterruptedError("wrapper interrupted by signal " + str(signum))



def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize,
         "Python -I -S -B")
    if sys.stdin.isatty():
        s=termios.tcgetattr(sys.stdin.fileno());s[0]=s[1]=s[3]=0
        s[6][termios.VMIN]=1;s[6][termios.VTIME]=0;termios.tcsetattr(sys.stdin.fileno(),termios.TCSANOW,s)
    print("BITMAP_EMPTY_FULL_SESSION_READY",flush=True)
    header=sys.stdin.buffer.readline(32);need(header.endswith(b"\n") and header[:-1].isdigit(),"payload length")
    count=int(header);need(0<count<=4*1024**2,"bounded payload")
    raw=sys.stdin.buffer.read(count);need(len(raw)==count and identity(raw)==PAYLOAD,"whole frozen payload")
    payload=json.loads(raw);planraw=payload["plan"].encode();need(identity(planraw)==PLAN,"whole frozen plan")
    plan=json.loads(planraw);files=payload["files"]
    cfg=json.loads(files["checkout/tools/linux_bitmap_empty_full_recovery.json"]["content"])
    expected={"checkout/"+v["path"]:{k:v[k] for k in PLAN} for v in cfg["inputs"].values()}
    expected["checkout/tools/linux_bitmap_empty_full_recovery.json"]={k:plan["configuration"][k] for k in PLAN}
    expected["checkout/tools/observe_linux_bitmap_empty_full_recovery.py.in"]={k:plan["observer"][k] for k in PLAN}
    need(len(expected)==36 and set(files)==set(expected),"exact thirty-six staged files without a compiler executable")
    hr=files["checkout/"+cfg["inputs"]["runner"]["path"]]["content"].encode()
    need(identity(hr)=={k:cfg["inputs"]["runner"][k] for k in PLAN},"whole original data-helper source")
    h=types.ModuleType("bitmap_empty_full_original_data_helpers");exec(compile(hr,"<e0a8>","exec"),h.__dict__)
    h.ROOT=ROOT;h.TOOLS=[];h.INPUTS={};h.EXPANDED_TAR_CHARGE=0
    signal.signal(signal.SIGALRM,h.alarm_handler);signal.alarm(750)
    need(Path("/tmp").resolve(strict=True)==Path("/tmp") and not ROOT.exists() and not ROOT.is_symlink(),
         "fresh canonical /tmp target")
    need(os.getuid()==1000,"fixed unprivileged execution UID")
    for role,wanted in cfg["measured_tools"].items():
        p=Path(wanted["path"]).resolve(strict=True);_,row=h.read(p)
        need(str(p)==wanted["path"] and {k:row[k] for k in PLAN}=={k:wanted[k] for k in PLAN},
             "whole measured host tool before any subject: "+role)
        if str(p) not in {r["path"] for r in h.TOOLS}: h.TOOLS.append({"path":str(p),**row})
    need(Path(sys.executable).resolve(strict=True)==Path(cfg["measured_tools"]["python"]["path"]),
         "actual measured Python")
    prior=cfg["prior_campaign"]
    prior_custody_name="checkout/"+cfg["inputs"]["prior_custody"]["path"]
    prior_custody_raw=files[prior_custody_name]["content"].encode()
    need(identity(prior_custody_raw)==expected[prior_custody_name],"whole fixed previous custody")
    prior_custody=json.loads(prior_custody_raw)
    previous_root=Path(prior["original_root"])
    need(not previous_root.is_symlink(),"ordinary preserved previous root")
    if previous_root.exists():
        need(previous_root.is_dir() and previous_root.resolve(strict=True)==previous_root
             and not previous_root.is_relative_to(ROOT),"separate canonical preserved previous root")
        previous_members={**prior_custody["members"],
            "originals.tar.gz":{**prior["archive"],"mode":0o600},
            "custody.json":{**identity(prior_custody_raw),"mode":0o600}}
        previous_names=set()
        for path in previous_root.rglob("*"):
            need(not path.is_symlink(),"previous-root symlink")
            if path.is_dir(): continue
            previous_names.add(str(path.relative_to(previous_root)))
        need(previous_names==set(previous_members) and len(previous_members)==100,
             "complete preserved previous-root file set")
        for name,wanted in previous_members.items():
            path=previous_root/name;_,row=h.read(path)
            need(row==wanted,"whole preserved previous-root file and mode")
            h.TOOLS.append({"path":str(path),**row})
    h.EXPANDED_TAR_CHARGE=prior["uncompressed_TAR"]["bytes"]
    need(type(h.EXPANDED_TAR_CHARGE) is int and 0<h.EXPANDED_TAR_CHARGE<=h.MAX_FILE,
         "bounded full failed-TAR conservative charge")
    h.budget()
    os.umask(0o077);ROOT.mkdir(mode=0o700)
    for name,row in files.items():
        p=PurePosixPath(name)
        need(p.as_posix()==name and not p.is_absolute() and ".." not in p.parts and row["mode"]==0o600,
             "ordinary staged path/mode")
        b=row["content"].encode() if row["encoding"]=="utf-8" else base64.b64decode(row["content"],validate=True)
        need(identity(b)==expected[name],"complete staged identity");h.save(name,b)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(150,150))
    resource.setrlimit(resource.RLIMIT_FSIZE,(h.MAX_FILE,h.MAX_FILE))
    start={"argv":plan["command"],"cwd":str(ROOT/"checkout"),"environment":{"PATH":"/usr/bin:/bin","LC_ALL":"C"},
        "timeout_seconds":660,"time_ns":time.time_ns(),"observed_in_memory_before_start":True,
        "persisted_after_terminal":True,"automatic_retry":False}
    p=None;out=b"";err=b"";failure=None;t=time.monotonic()
    ownership=None;closure=None;capture_complete=False
    signal.signal(signal.SIGTERM,wrapper_stop_signal)
    signal.signal(signal.SIGHUP,wrapper_stop_signal)
    try:
        ownership=begin_child_ownership()
        p=subprocess.Popen(start["argv"],cwd=start["cwd"],env=start["environment"],stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True,start_new_session=True)
        out,err=p.communicate(timeout=660)
        need(len(out)<=h.MIB and len(err)<=h.MIB,"bounded complete observer streams")
        capture_complete=True
    except BaseException as e:
        failure={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
    finally:
        closure=close_owned_descendants(ownership)
        h.QUIESCENT=closure["closed"] is True
        if h.QUIESCENT and p is not None:
            root_reaped=[row for row in closure["reaped"] if row["pid"]==p.pid]
            if p.returncode is None and root_reaped:
                p.returncode=root_reaped[-1]["exit_code"]
            if not capture_complete:
                try:
                    out,err=p.communicate(timeout=5)
                    need(len(out)<=h.MIB and len(err)<=h.MIB,"bounded terminal observer streams")
                    capture_complete=True
                except BaseException as e:
                    failure={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc(),
                             "earlier_failure":failure}
            for stream in (p.stdout,p.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
        elif h.QUIESCENT and p is None:
            capture_complete=True
        if failure is None and (closure["signals"] or closure["reaped"]):
            failure={"type":"UnexpectedOwnedDescendants",
                     "message":"Nominal observer completion left owned descendants requiring cleanup"}
    result={"started":p is not None,"pid":p.pid if p else None,"exit_code":p.returncode if p else None,
        "seconds":round(time.monotonic()-t,6),"owned_descendants_closed":h.QUIESCENT,
        "owned_group_absent":p is None or not h.group_alive(p.pid),
        "observer_streams_complete":capture_complete,"nested_process_closure":closure,
        "error":failure,"stdout":identity(out),"stderr":identity(err)}
    if not h.QUIESCENT or not capture_complete:
        print("BITMAP_EMPTY_FULL_CUSTODY_INCOMPLETE "+json.dumps({
            "status":"CLOSURE_OR_STREAM_CUSTODY_UNKNOWN","observer":result,
            "complete_originals_retained":False,"original_local_files_deleted":False,
            "archive_sealed":False,"automatic_retry":False},sort_keys=True),flush=True)
        signal.alarm(0)
        return 1
    reportpath=ROOT/"output/report.json";report=json.loads(h.read(reportpath)[0]) if reportpath.exists() else None
    if report:
        recorded_charge=report.get("budget_before_report",{}).get("expanded_original_TAR_conservative_charge",0)
        need(recorded_charge in (0,h.EXPANDED_TAR_CHARGE),"same conservative failed-TAR charge")
        for name,row in report.get("inputs",{}).items():
            if not Path(name).is_relative_to(ROOT) and name not in {r["path"] for r in h.TOOLS}:
                h.TOOLS.append({"path":name,**row})
    for name,b in {"execution/plan.json":planraw,"execution/launcher.py":FROZEN_SOURCE,
        "execution/observer-start.json":h.serial(start),"execution/observer-result.json":h.serial(result),
        "execution/observer.stdout":out,"execution/observer.stderr":err}.items(): h.save(name,b)
    passed=bool(result["exit_code"]==0 and failure is None and report and
        report["status"]=="LINUX_BITMAP_EMPTY_FULL_8410_RETURNED_8_TRAPS_PASS" and report["actual_HIA_compiler_calls"]==0 and report["provider_compiler_invocations"]==0 and
        report["historical_original_HIA_compiler_calls"]==2 and report["GCC_version_queried_in_this_execution"] is False and
        [row["label"] for row in report["commands"]]==["gcc-build","native-guarded"] and
        report["actual_GCC_builds"]==1 and report["actual_native_runs"]==1 and report["actual_native_entries"]==8418 and
        report["actual_native_returned_entries"]==8410 and report["actual_native_trap_entries"]==8)
    members={};buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w",format=tarfile.USTAR_FORMAT) as a:
        for p in sorted(ROOT.rglob("*")):
            if p.is_dir(): continue
            b,row=h.read(p);name=str(p.relative_to(ROOT));members[name]=row
            m=tarfile.TarInfo(name);m.size=len(b);m.mode=row["mode"]
            m.uid=m.gid=m.mtime=0;m.uname=m.gname="";a.addfile(m,io.BytesIO(b))
    tarraw=buf.getvalue();need(len(tarraw)<=h.MAX_FILE,"complete USTAR cap")
    packed=gzip.compress(tarraw,mtime=0)
    need(len(packed)<=32*h.MIB and gzip.decompress(packed)==tarraw,"complete gzip EOF/CRC and TAR bytes")
    seen=set()
    with tarfile.open(fileobj=io.BytesIO(tarraw),mode="r:") as a:
        for m in a:
            need(m.isfile() and m.name in members and m.name not in seen,"exact archive member")
            need({**identity(a.extractfile(m).read()),"mode":m.mode}==members[m.name],"whole archived bytes/mode")
            seen.add(m.name)
    need(seen==set(members),"complete original archive")
    h.save("originals.tar.gz",packed)
    receipt={"schema":"heptakernel.linux-bitmap-empty-full-native-actual-custody.v1",
        "status":"BITMAP_EMPTY_FULL_TYPED_8410_RETURNED_8_TRAPS_PASS" if passed else "BITMAP_EMPTY_FULL_CAMPAIGN_FAIL",
        "launcher":identity(FROZEN_SOURCE),"payload":PAYLOAD,"plan":PLAN,"observer":result,
        "report":identity(h.read(reportpath)[0]) if reportpath.exists() else None,
        "archive":identity(packed),"uncompressed_TAR":identity(tarraw),"members":members,
        "complete_originals_retained":True,"original_local_files_deleted":False,
        "nested_process_closure":closure,"owned_descendants_closed":True,"observer_streams_complete":True,
        "execution_kind":"DOWNSTREAM_ONLY_REUSE_PREVIOUS_TWO_SUCCESSFUL_COMPILES",
        "prior_campaign":prior,
        "scope":"Only one corrected GCC build and one native run; both previous successful HIA outputs and the unchanged provider are reused from the complete failed archive. No HIA compiler, version-query or prior subject replay. Separate ordinary, zero, early-return and checked-trap counts; no kernel or guest activation.",
        "system_libraries_complete_custody":False,"actual_external_tools":h.TOOLS,"budget_before_receipt":h.budget()}
    rr=h.serial(receipt);h.save("custody.json",rr);h.budget()
    print("BITMAP_EMPTY_FULL_RESULT "+json.dumps({"status":receipt["status"],"observer_exit_code":result["exit_code"],
        "report":receipt["report"],"archive":receipt["archive"],"receipt":identity(rr)},sort_keys=True),flush=True)
    for i,at in enumerate(range(0,len(packed),8190)):
        print("BITMAP_EMPTY_FULL_ARCHIVE_PART "+str(i)+" "+base64.b64encode(packed[at:at+8190]).decode(),flush=True)
        need(sys.stdin.buffer.readline(32)==b"ACK\n","archive acknowledgement")
    print("BITMAP_EMPTY_FULL_ARCHIVE_RECEIPT "+base64.b64encode(rr).decode(),flush=True)
    print("BITMAP_EMPTY_FULL_ARCHIVE_DONE "+json.dumps(identity(packed),sort_keys=True),flush=True)
    signal.alarm(0);return 0 if passed else 1
try:
    raise SystemExit(main())
except SystemExit:
    raise
except BaseException as e:
    print("BITMAP_EMPTY_FULL_CAPTURE_FAILURE "+json.dumps({"type":type(e).__name__,"message":str(e),
        "automatic_retry":False,"original_local_files_deleted":False},sort_keys=True),flush=True)
    raise SystemExit(1)
