#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Stage the exact PMM weight inputs and run the frozen six-object observer."""
from pathlib import Path
import argparse, ctypes, hashlib, json, os, resource, signal, stat, sys, time, traceback, types
CONFIGURATION = {"bytes":29210,"sha256":"1711a3115a1e1b27b449eedf8392a27485643ad60dfdf196505c7f3f04e4e0f9","git_blob":"bc4c5fd40bc3f46e30ccb711b67c1d8dbee2381a"}
OBSERVER = {"bytes":27056,"sha256":"b18815869c333292ae5ebc01d5243236fe7b4a26c1ca51e674c85cf7089ce97e","git_blob":"d95ff58a1ed8abe5eca13d5ea549eea3fa5fdda2"}
CONFIG_PATH = "tools/pmm_bitmap_integrity_weight_native.json"
OBSERVER_PATH = "tools/observe_pmm_bitmap_integrity_weight_native.py.in"
MAX_FILE = 64 * 1024 * 1024

def bootstrap_read(path, expected):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink() or before.st_nlink != 1:
        raise ValueError("ordinary fixed source: " + str(path))
    if before.st_size > MAX_FILE:
        raise ValueError("64 MiB fixed-source bound")
    with path.open("rb") as stream:
        raw = stream.read(MAX_FILE + 1)
    after = path.lstat()
    identity = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    if (len(raw) != after.st_size or len(raw) > MAX_FILE or
        (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
        (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or
        identity != {key: expected[key] for key in identity}):
        raise ValueError("whole stable fixed source: " + str(path))
    return raw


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


def stage_and_run(h, args, repo, cfg, config_raw, helper_raw):
    root = Path(args.output).absolute()
    h.need(not root.exists() and not root.is_symlink(), "choose a fresh output directory")
    h.ROOT = root.resolve(strict=False)
    h.need(not h.ROOT.exists() and not h.ROOT.is_symlink() and h.ROOT != repo
           and not repo.is_relative_to(h.ROOT), "fresh output cannot enclose repository")
    h.INPUTS = {}; h.TOOLS = []; h.EXPANDED_TAR_CHARGE = 0
    h.QUIESCENT = True; h.OWN_ROOT = False
    h.REPORT = {"schema":"heptakernel.pmm-bitmap-weight-build-entry.v1",
        "status":"STARTED","commands":[],"prepare_only":args.prepare_only,
        "original_compiler_calls":0,"original_native_runs":0,"automatic_retry":False,
        "kernel_or_guest_activation":False,"full_linux_complete":False}
    seen = set()
    def admit(path, wanted, role):
        h.need(not path.is_symlink(), "ordinary fixed input")
        path = path.resolve(strict=True)
        h.need(not path.is_relative_to(h.ROOT), "input outside fresh output")
        raw = h.take(path, wanted)
        if str(path) not in seen:
            seen.add(str(path))
            h.TOOLS.append({"path":str(path),**h.INPUTS[str(path)],"role":role})
        return raw
    staged = {}
    for role, row in cfg["inputs"].items():
        name = row["path"]; relative = Path(name)
        h.need(not relative.is_absolute() and relative.as_posix() == name
               and ".." not in relative.parts and "\\" not in name and name not in staged,
               "unique ordinary repository path")
        path = repo / relative
        h.need(path.resolve(strict=True).is_relative_to(repo), "repository-local source")
        staged[name] = admit(path, row, role)
    h.need(len(staged) == 32 and staged[cfg["inputs"]["runner"]["path"]] == helper_raw,
           "exact 32 original input files")
    staged[CONFIG_PATH] = admit(repo / CONFIG_PATH, CONFIGURATION, "configuration")
    staged[OBSERVER_PATH] = admit(repo / OBSERVER_PATH, OBSERVER, "original-observer")
    h.need(len(staged) == 34 and staged[CONFIG_PATH] == config_raw, "complete 34-file checkout")
    own_raw = admit(Path(__file__), None, "build-entry")
    tools = {}
    for role, row in cfg["measured_tools"].items():
        tools[role] = {"path":row["path"],**h.identity(admit(Path(row["path"]),row,"host-"+role))}
    h.need(Path(sys.executable).resolve(strict=True) == Path(tools["python"]["path"]),
           "measured original Python")
    h.REPORT.update(source=h.identity(own_raw),configuration=h.identity(config_raw),
        observer=OBSERVER,environment={"python":sys.version,"uid":os.getuid(),"gid":os.getgid(),
        "tools":tools,"system_library_complete_custody":False})
    h.budget(h.MIB); os.umask(0o077)
    h.ROOT.parent.mkdir(parents=True, exist_ok=True); h.ROOT.mkdir(mode=0o700)
    h.OWN_ROOT = True
    h.save("control/build-entry.py", own_raw)
    for name, raw in staged.items(): h.save("checkout/"+name, raw)
    checkout = h.ROOT / "checkout"
    h.REPORT["staged_files"] = {name:h.identity(raw) for name,raw in staged.items()}
    if args.prepare_only:
        h.REPORT["status"] = "EXACT_34_INPUTS_PREPARED"
    else:
        (h.ROOT / "native/tmp").mkdir(parents=True)
        bootstrap = ("import os,runpy,sys; os.environ['HEPTAKERNEL_OBSERVER_GIT_BLOB']='"
            + OBSERVER["git_blob"] + "'; script=sys.argv.pop(1); runpy.run_path(script,run_name='__main__')")
        command = [tools["python"]["path"],"-I","-S","-B","-c",bootstrap,
            str(checkout / OBSERVER_PATH),"--output",str(h.ROOT / "run")]
        h.REPORT["original_native_runs"] = None  # Unknown until the complete child report is admitted.
        h.invoke("original-observer",command,660,8*h.MIB)
        raw = h.read(h.ROOT / "run/report.json")[0]; report = json.loads(raw)
        h.need(report["schema"] == "heptakernel.pmm-bitmap-weight-six-object-native-observation.v1"
               and report["status"] == "SIX_ORIGINAL_OBJECTS_PMM_AND_PACKED_GUARDED_12136_PASS"
               and report["actual_HIA_compiler_calls"] == 0
               and report["actual_GCC_version_queries"] == 1 and report["actual_GCC_builds"] == 1
               and report["actual_native_runs"] == 1 and report["actual_native_entries"] == 12136
               and report["all_six_objects_reused"] is True
               and report["all_inputs_and_measured_tools_reread"] is True,
               "complete original six-object result")
        h.need(len(report["commands"]) == 3 and all(c["started"] is True
               and c["exit_code"] == 0 and c["stderr"]["bytes"] == 0 for c in report["commands"]),
               "all three original GCC/native commands")
        h.REPORT.update(status="ORIGINAL_SIX_OBJECT_NATIVE_12136_PASS",original_native_runs=1,
            original_GCC_builds=1,original_native_entries=12136,original_report=h.identity(raw))
    for name, raw in staged.items():
        h.need(h.read(checkout / name)[0] == raw, "staged input unchanged: "+name)
    for name, wanted in h.INPUTS.items():
        h.need(h.read(Path(name))[1] == wanted, "whole original source/tool reread: "+name)
    h.REPORT["all_original_and_staged_inputs_reread"] = True

def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and __debug__):
        raise SystemExit("Use Python -I -S -B with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository",default=str(Path(__file__).resolve(strict=True).parent.parent))
    parser.add_argument("--output",required=True,help="Fresh directory; all completed or failed output is retained")
    parser.add_argument("--prepare-only",action="store_true",help="Stage exact inputs without GCC or native execution")
    args = parser.parse_args(); repo = Path(args.repository).resolve(strict=True)
    config_raw = bootstrap_read(repo / CONFIG_PATH,CONFIGURATION); cfg = json.loads(config_raw)
    helper_path = repo / cfg["inputs"]["runner"]["path"]
    helper_raw = bootstrap_read(helper_path,cfg["inputs"]["runner"])
    h = types.ModuleType("pmm_weight_original_build_support"); h.__file__ = str(helper_path)
    exec(compile(helper_raw,str(helper_path),"exec"),h.__dict__)
    h.OWN_ROOT = False; h.ROOT = Path(args.output).absolute()
    h.REPORT = {"status":"PREFLIGHT","commands":[],"original_native_runs":0}
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,2*1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(150,150))
    resource.setrlimit(resource.RLIMIT_FSIZE,(64*1024**2,64*1024**2))
    signal.signal(signal.SIGALRM,h.alarm_handler)
    signal.signal(signal.SIGTERM,wrapper_stop_signal)
    signal.signal(signal.SIGHUP,wrapper_stop_signal)
    signal.alarm(750)
    status = 1; ownership = None
    try:
        ownership = begin_child_ownership()
        stage_and_run(h,args,repo,cfg,config_raw,helper_raw)
        status = 0
    except BaseException as error:
        h.REPORT.update(status="FAIL",error={"type":type(error).__name__,
            "message":str(error),"traceback":traceback.format_exc()})
    finally:
        signal.alarm(0)
        closure = close_owned_descendants(ownership)
        h.REPORT["nested_process_closure"] = closure
        h.QUIESCENT = closure["closed"] is True
        if not h.QUIESCENT:
            h.REPORT["status"] = "FAIL_CLOSURE_UNKNOWN"
            status = 1
        elif status == 0 and (closure["signals"] or closure["reaped"]):
            h.REPORT["status"] = "FAIL_UNEXPECTED_OWNED_DESCENDANTS"
            status = 1
    final_budget = None
    if h.OWN_ROOT and h.QUIESCENT:
        try:
            h.REPORT["inputs"] = h.INPUTS
            h.REPORT["budget_before_report"] = h.budget(h.MIB)
            h.save("report.json",h.serial(h.REPORT)); final_budget = h.budget()
        except BaseException as error:
            print("PMM_WEIGHT_BUILD_REPORT_FAILURE "+repr(error),file=sys.stderr); status = 1
    elif h.OWN_ROOT:
        print("PMM_WEIGHT_BUILD_CUSTODY_INCOMPLETE: owned descendants not proven closed",
              file=sys.stderr)
    print("PMM_WEIGHT_BUILD_RESULT "+json.dumps({"status":h.REPORT["status"],
        "output":str(h.ROOT),"prepare_only":args.prepare_only,"original_compiler_calls":0,
        "original_native_runs":h.REPORT["original_native_runs"],"final_budget":final_budget,
        "owned_descendants_closed":h.QUIESCENT is True,
        "complete_failure_custody":h.OWN_ROOT and h.QUIESCENT is True,
        "automatic_retry":False},sort_keys=True),flush=True)
    return status

if __name__ == "__main__":
    raise SystemExit(main())
