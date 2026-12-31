#!/usr/bin/env python3
"""Freeze fixed ordinary evidence before importing the new context admission."""
import argparse, hashlib, importlib, json, os, signal, stat, sys, time, traceback, unittest
from pathlib import Path
FROZEN_ROOT=Path("/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/worktree")
FAILED_OUTPUT=FROZEN_ROOT.parent/"native-build-r1"
EVIDENCE={
 "failed_build":(440619,"5a54fedef3893cc14575abd61fddc11a35fc7931a2a1ceab3a4d19ecbe3e46a2"),
 "diagnostic":(73947,"d68864e1eb0866ffc6cb0a96711c5b704c6e802cb9b51ea5163156c7c09d2db4"),
 "runtime104_extract":(1777088,"363876a1553ed9a31e9a4e10efc5cb60930088876d2cae6c381c56a60ea66529")}
SUPPORT={
 "tests/x86_vfs_poll_zero_v1_dispatch_stack_context.py":(31500,"6841e0604f0a15ff13b6418d58674af9e1e207b0b33d5442417d0b154d95848b"),
 "tests/test_x86_vfs_poll_zero_v1_dispatch_stack_context.py":(12817,"68692ecbc131861ee1441d539825d54beff8d3315ca7d5cfabdaf60fcfe97ca9"),
 "docs/native-x86-vfs-poll-zero-dispatch-context-v1.md":(8035,"e7f649f13ddeca33d66a02360996e5c990e970ab994bd8cbfb594ca54deefc5c")}
SIGNALS=(signal.SIGINT,signal.SIGTERM)
def need(ok,message):
    if ok is not True:raise ValueError(message)
def sha(data):return hashlib.sha256(data).hexdigest()
def strict(raw):
    def pairs(items):
        out={}
        for key,value in items:
            need(key not in out,"Duplicate key");out[key]=value
        return out
    return json.loads(raw,object_pairs_hook=pairs,
        parse_constant=lambda value:(_ for _ in ()).throw(ValueError("Nonfinite JSON")))
def equal(a,b):
    return json.dumps(a,sort_keys=True,separators=(",",":"))==json.dumps(b,sort_keys=True,separators=(",",":"))
def read(path):
    p=Path(path)
    need(p.is_absolute() and not any(x.startswith(".hepta-") for x in p.parts),"Explicit ordinary absolute path required")
    for parent in list(p.parents)[:-1]:need(stat.S_ISDIR(os.lstat(parent).st_mode),"Non-directory parent")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode),"Regular file required")
        parts=[]
        while True:
            chunk=os.read(fd,1048576)
            if not chunk:break
            parts.append(chunk)
        after=os.fstat(fd)
    finally:os.close(fd)
    key=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    need(key(before)==key(after)==key(os.lstat(p)),"Changed file endpoint")
    raw=b"".join(parts)
    return raw,{"path":str(p),"bytes":len(raw),"sha256":sha(raw),"mode":stat.S_IMODE(before.st_mode),
        "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def bound(path,expected):
    raw,row=read(path)
    for key in ("bytes","sha256"):need(equal(row[key],expected[key]),"Pinned "+key+" differs: "+str(path))
    if "git_blob" in expected:need(row["git_blob"]==expected["git_blob"],"Git blob differs")
    if "mode" in expected:need(equal(row["mode"],expected["mode"]),"Pinned mode differs")
    return raw,row
def save(path,value):
    raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    tmp=Path(str(path)+".next")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    finally:os.close(fd)
    os.replace(tmp,path)
def freeze_original(report,failed_path):
    root=Path(report["output"]);need(Path(failed_path)==root/"report.json","Original report path differs")
    declared=report["output_files"]
    need(type(declared) is dict and len(declared)==1002,"Exact 1002 declared original artifacts required")
    expected={str(root/name) for name in declared}|{str(root/"report.json")}
    seen=set()
    def walk(directory):
        with os.scandir(directory) as iterator:entries=sorted(list(iterator),key=lambda x:x.name)
        for item in entries:
            need(not item.name.startswith(".hepta-"),"Stopped/private sidecar")
            st=item.stat(follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):walk(Path(item.path))
            else:need(stat.S_ISREG(st.st_mode),"Nonordinary original artifact");seen.add(str(Path(item.path)))
    walk(root);need(seen==expected,"Unknown or missing original artifact")
    frozen={}
    for relative,row in declared.items():
        path=root/relative
        need(str(path)==row["path"] and path.is_relative_to(root),"Artifact escaped fixed root")
        _,frozen[str(path)]=bound(path,row)
    source=report["source_inputs"]
    need(type(source) is dict and len(source)==122,"Exact original 122-source closure required")
    for relative,row in source.items():
        path=FROZEN_ROOT/relative
        need(str(path)==row["path"] and path.is_relative_to(FROZEN_ROOT),"Source root differs")
        _,frozen[str(path)]=bound(path,row)
    tools=list(report["tools"]["external"].values())
    for profile in report["tools"]["profiles"].values():tools.extend(profile.values())
    for row in tools:
        _,actual=bound(Path(row["path"]),row)
        if actual["path"] in frozen:need(equal(frozen[actual["path"]],actual),"Conflicting tool identity")
        frozen[actual["path"]]=actual
    _,frozen[str(root/"report.json")]=bound(root/"report.json",
        {"bytes":EVIDENCE["failed_build"][0],"sha256":EVIDENCE["failed_build"][1]})
    return frozen

class ReadOnlyAudit:
    def __init__(self,path,allowed,roots):
        self.path=path;self.stream=path.open("x");self.rows=[]
        self.allowed=set(allowed);self.roots=tuple(roots);self.active=False;self.completed=False
    def observe(self,name,args):
        if not self.active:return
        reject=name in ("subprocess.Popen","os.system","os.fork","os.posix_spawn","os.posix_spawnp")
        system=name=="ctypes.dlopen" and args and args[0] is None
        if name=="ctypes.dlopen" and not system:reject=True
        if name=="exec" and args:
            filename=getattr(args[0],"co_filename","")
            if any(filename.startswith(str(root)+"/") for root in self.roots):
                reject=reject or filename not in self.allowed
        if reject or system:
            row={"index":len(self.rows),"event":name,"arguments":repr(args),
                 "allowed_system_handle":bool(system),"rejected":bool(reject)}
            self.rows.append(row);self.stream.write(json.dumps(row,sort_keys=True)+"\n");self.stream.flush()
        if reject:raise RuntimeError("Unplanned process/subject load/local code: "+name)
    def start(self):
        self.active=True;sys.addaudithook(self.observe)
    def finish(self,success):
        self.active=False;self.completed=success;self.stream.close()
    def receipt(self):
        return {"scope_completed":self.completed,"active":self.active,
            "system_handle_loads":sum(row["allowed_system_handle"] for row in self.rows),
            "rejected_attempts":sum(row["rejected"] for row in self.rows),
            "new_subprocess_attempts":sum(row["event"] in ("subprocess.Popen","os.system","os.fork","os.posix_spawn","os.posix_spawnp") for row in self.rows),
            "new_subject_library_load_attempts":sum(row["event"]=="ctypes.dlopen" and row["rejected"] for row in self.rows),
            "events":self.rows,"journal":read(self.path)[1]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode",choices=("contracts","admit"),required=True)
    parser.add_argument("--support-root",type=Path,required=True)
    parser.add_argument("--failed-build",type=Path,required=True)
    parser.add_argument("--diagnostic",type=Path,required=True)
    parser.add_argument("--runtime104-extract",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"Use -I -S -B")
    need("ctypes" not in sys.modules,"Startup ctypes handle would be outside this audit")
    support=args.support_root.absolute();output=args.output.absolute();failed=args.failed_build.absolute()
    need(all(path==path.resolve(strict=False) for path in (support,output,failed)),
         "Canonical paths without symlink or parent aliases required")
    need(failed==FAILED_OUTPUT/"report.json","Original failed-build report root differs")
    need(support!=FROZEN_ROOT and not output.is_relative_to(FROZEN_ROOT) and
         not output.is_relative_to(FAILED_OUTPUT),"Separate support/evidence roots required")
    output.mkdir(parents=True,exist_ok=False)
    report={"schema":"heptakernel.poll-zero-dispatch-context-first-file-gate.v1","status":"RUNNING",
        "mode":args.mode,"output":str(output),"argv":sys.argv,"pid":os.getpid(),
        "python":read(Path(sys.executable).resolve())[1],"controller":read(Path(__file__).resolve())[1],
        "frozen_inputs_before":{},"evidence_before":{},"signals":[],"pending_signals_at_cutoff":[],
        "original_build_status":"FAIL","new_kernel_image":False,"default_runtime_adopted":False}
    save(output/"report.json",report)
    observed=None;failure=None;installed={};began=time.monotonic_ns()
    def interrupted(number,frame):
        report["signals"].append({"signal":number,"monotonic_ns":str(time.monotonic_ns())})
    try:
        for number in SIGNALS:
            installed[number]=signal.getsignal(number);signal.signal(number,interrupted)
        paths={"failed_build":str(args.failed_build.absolute()),"diagnostic":str(args.diagnostic.absolute()),
               "runtime104_extract":str(args.runtime104_extract.absolute())}
        data={}
        for role,pin in EVIDENCE.items():
            raw,receipt=bound(Path(paths[role]),{"bytes":pin[0],"sha256":pin[1]})
            data[role]=strict(raw);report["evidence_before"][role]=receipt
        old=data["failed_build"]
        frozen=freeze_original(old,paths["failed_build"])
        need(equal(report["python"]["sha256"],old["tools"]["external"]["python"]["sha256"]) and
             equal(report["python"]["bytes"],old["tools"]["external"]["python"]["bytes"]),
             "Use the original fixed interpreter")
        for name,pin in SUPPORT.items():
            _,frozen[str(support/name)]=bound(support/name,{"bytes":pin[0],"sha256":pin[1]})
        frozen[report["controller"]["path"]]=report["controller"]
        report["frozen_inputs_before"]=frozen
        report["declared_original_artifacts"]=1002
        report["original_source_inputs"]=122
        save(output/"report.json",report)
        need(not report["signals"],"Cancelled before candidate import")
        sys.pycache_prefix=str(output/"never-bytecode-cache")
        sys.path.insert(0,str(support/"tests"))
        observed=ReadOnlyAudit(output/"execution-events.jsonl",frozen,(support,FROZEN_ROOT))
        observed.start()
        helper=importlib.import_module("x86_vfs_poll_zero_v1_dispatch_stack_context")
        need(Path(helper.__file__).absolute()==support/"tests/x86_vfs_poll_zero_v1_dispatch_stack_context.py",
             "Wrong helper import")
        if args.mode=="contracts":
            tests=importlib.import_module("test_x86_vfs_poll_zero_v1_dispatch_stack_context")
            need(Path(tests.__file__).absolute()==support/"tests/test_x86_vfs_poll_zero_v1_dispatch_stack_context.py",
                 "Wrong contract import")
            tests.FIXTURES=data
            suite=unittest.defaultTestLoader.loadTestsFromModule(tests)
            result=unittest.TextTestRunner(stream=sys.stderr,verbosity=2).run(suite)
            report["contracts"]={"tests_run":result.testsRun,"failures":len(result.failures),
                "errors":len(result.errors),"skipped":len(result.skipped),"expected_failures":len(result.expectedFailures),
                "unexpected_successes":len(result.unexpectedSuccesses),"successful":result.wasSuccessful()}
            need(equal(report["contracts"],{"tests_run":28,"failures":0,"errors":0,"skipped":0,
                "expected_failures":0,"unexpected_successes":0,"successful":True}),"New focused contracts failed")
        else:
            result=helper.admit(output/"context-admission",Path(paths["failed_build"]),
                Path(paths["diagnostic"]),Path(paths["runtime104_extract"]))
            need(result["status"]=="ADMITTED_CONTEXT","File-only context was not admitted")
            report["admission_report"]=read(output/"context-admission/report.json")[1]
        for name,row in frozen.items():need(equal(read(Path(name))[1],row),"Frozen source/tool changed")
        support_keys={str(support/name) for name in SUPPORT}|{report["controller"]["path"]}
        need(equal(freeze_original(old,paths["failed_build"]),
                   {key:value for key,value in frozen.items() if key not in support_keys}),
             "Original exact ordinary inventory changed")
        for role,row in report["evidence_before"].items():
            need(equal(read(Path(row["path"]))[1],row),"Fixed evidence changed")
        report["imported_local_files"]=sorted({str(Path(module.__file__).absolute()) for module in list(sys.modules.values())
            if getattr(module,"__file__",None) and any(str(Path(module.__file__).absolute()).startswith(str(root)+"/")
                for root in (support,FROZEN_ROOT))})
        need(set(report["imported_local_files"])<=set(frozen),"Unfrozen local import")
        need(not report["signals"],"Cancelled during file-only gate")
    except BaseException as error:
        failure=error;report.update(error=repr(error),traceback=traceback.format_exc())
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK,SIGNALS)
        report["pending_signals_at_cutoff"]=sorted(set(signal.sigpending())&set(SIGNALS))
        if (report["signals"] or report["pending_signals_at_cutoff"]) and failure is None:
            failure=InterruptedError("Cancelled before terminal cutoff");report["error"]=repr(failure)
        if observed is not None:
            observed.finish(failure is None)
            report["execution_audit"]=observed.receipt()
            if report["execution_audit"]["rejected_attempts"] and failure is None:
                failure=ValueError("An unplanned operation was attempted");report["error"]=repr(failure)
        report["elapsed_ns"]=str(time.monotonic_ns()-began)
        report["status"]="PASS" if failure is None else "FAIL"
        report["exit"]=0 if failure is None else 1
        save(output/"report.json",report)
        for number,handler in installed.items():signal.signal(number,handler)
        # Keep INT/TERM blocked after sealing this standalone process terminal.
    print(json.dumps({"status":report["status"],"mode":args.mode,"report":str(output/"report.json")},sort_keys=True))
    if failure is not None:raise SystemExit(1)

if __name__=="__main__":
    main()
