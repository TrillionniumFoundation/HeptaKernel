#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze original evidence and new support before audited continuation imports."""
import argparse, contextlib, hashlib, importlib, json, os, re, signal, stat, sys, time, traceback, unittest
from pathlib import Path
FROZEN_ROOT=Path("/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/worktree")
FAILED_OUTPUT=FROZEN_ROOT.parent/"native-build-r1"
SCHEMA="heptakernel.poll-zero-dispatch-context-native-outer.v1"
MANIFEST_SCHEMA="heptakernel.poll-zero-dispatch-context-continuation-source.v1"
EVIDENCE={
 "failed_build":(440619,"5a54fedef3893cc14575abd61fddc11a35fc7931a2a1ceab3a4d19ecbe3e46a2")}
SUPPORT_NAMES=(
 "tests/x86_vfs_poll_zero_v1_dispatch_stack_context.py",
 "tests/test_x86_vfs_poll_zero_v1_dispatch_stack_context.py",
 "docs/native-x86-vfs-poll-zero-dispatch-context-v1.md",
 "tools/run_x86_vfs_poll_zero_dispatch_context_file_gates_v1.py",
 "tests/x86_vfs_poll_zero_v1_host_stack_gate.py",
 "tests/test_x86_vfs_poll_zero_v1_host_stack_gate.py",
    "docs/native-x86-vfs-poll-zero-host-stack-gate-v1.md",
 "tests/test_x86_vfs_poll_zero_v1_dispatch_context_native.py",
 "tests/test_x86_vfs_poll_zero_v1_dispatch_context_contract.py",
 "docs/native-x86-vfs-poll-zero-dispatch-context-continuation-v1.md",
 "tools/run_x86_vfs_poll_zero_dispatch_context_native_v1.py")
LIBC_PATH="/usr/lib/x86_64-linux-gnu/libc.so.6"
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


FIXED_SUPPORT={
 "tests/x86_vfs_poll_zero_v1_dispatch_stack_context.py":(31500,"6841e0604f0a15ff13b6418d58674af9e1e207b0b33d5442417d0b154d95848b"),
 "tests/test_x86_vfs_poll_zero_v1_dispatch_stack_context.py":(12817,"68692ecbc131861ee1441d539825d54beff8d3315ca7d5cfabdaf60fcfe97ca9"),
 "docs/native-x86-vfs-poll-zero-dispatch-context-v1.md":(8035,"e7f649f13ddeca33d66a02360996e5c990e970ab994bd8cbfb594ca54deefc5c"),
 "tools/run_x86_vfs_poll_zero_dispatch_context_file_gates_v1.py":(14773,"3cc9c97675cb795052cc74739ef76352b287f3b607c5928d7e6c628098979646")}
def freeze_support(manifest_path,support):
    raw,manifest_identity=read(manifest_path);manifest=strict(raw)
    need(manifest["schema"]==MANIFEST_SCHEMA and manifest["root"]==str(support),
         "Exact continuation source manifest required")
    rows=manifest["files"]
    need(type(rows) is list and len(rows)==len(SUPPORT_NAMES) and
         {row["path"] for row in rows}==set(SUPPORT_NAMES),"Exact eleven support files required")
    frozen={}
    for row in rows:
        name=row["path"];relative=Path(name)
        need(not relative.is_absolute() and all(x not in (".","..") for x in relative.parts),
             "Invalid support source path")
        need(type(row["bytes"]) is int and row["bytes"]>0 and type(row["mode"]) is int and
             row["mode"]==0o644,"Exact source size/mode required")
        if name in FIXED_SUPPORT:
            need(equal((row["bytes"],row["sha256"]),FIXED_SUPPORT[name]),"Published context source changed")
        _,frozen[str(support/relative)]=bound(support/relative,row)
    frozen[manifest_identity["path"]]=manifest_identity
    return manifest,manifest_identity,frozen
def audit_counts(rows):
    need(type(rows) is list,"Audit rows required")
    result={"system_handle_loads":0,"subject_library_load_attempts":0,
            "host_library_load_attempts":0,"subprocess_attempts":0,"rejected_attempts":0}
    for index,row in enumerate(rows):
        need(type(row) is dict and type(row["index"]) is int and row["index"]==index and
             type(row["allowed"]) is bool,"Typed audit order required")
        label=row["classification"]
        need(label in ("system-handle","subject-load","host-load","worker","rejected"),
             "Unknown audited operation")
        if label=="system-handle":result["system_handle_loads"]+=1
        elif label=="subject-load":result["subject_library_load_attempts"]+=1
        elif label=="host-load":result["host_library_load_attempts"]+=1
        elif label=="worker":result["subprocess_attempts"]+=1
        if row["allowed"] is not True:result["rejected_attempts"]+=1
    return result


class ExecutionBoundary:
    outer_schema=SCHEMA
    def __init__(self,path,allowed,roots,mode,manifest_path,support):
        self.path=path;self.stream=path.open("x")
        self.allowed=set(allowed);self.roots=tuple(roots)
        self.mode=mode;self.manifest_path=Path(manifest_path);self.support=Path(support)
        self.rows=[];self.active=False;self.completed=False
        self.phase="startup";self.permitted=None
    def start(self):
        self.active=True;sys.addaudithook(self.observe)
    def _record(self,name,args,label,allowed):
        row={"index":len(self.rows),"event":name,"classification":label,
             "allowed":allowed,"phase":self.phase}
        if name=="ctypes.dlopen":row["path"]=args[0]
        elif name=="subprocess.Popen":
            row.update(executable=str(args[0]),argv=list(args[1]),
                       cwd=str(args[2]),environment=args[3])
        else:row["arguments"]=repr(args)
        self.rows.append(row)
        self.stream.write(json.dumps(row,sort_keys=True,allow_nan=False)+"\n")
        self.stream.flush()
        return row
    def observe(self,name,args):
        if not self.active:return
        if name=="ctypes.dlopen":
            path=args[0] if args else "MISSING"
            label,allowed="rejected",False
            if path is None and self.phase=="startup":
                label,allowed="system-handle",True
            elif self.permitted is not None and self.permitted["consumed"]==0:
                kind=self.permitted["kind"]
                if kind=="subject" and type(path) is str and re.fullmatch(r"/proc/self/fd/[0-9]+",path):
                    label,allowed="subject-load",True
                elif kind=="host" and path==self.permitted["path"]==LIBC_PATH:
                    label,allowed="host-load",True
            if allowed and label!="system-handle":self.permitted["consumed"]+=1
            self._record(name,args,label,allowed)
            if not allowed:raise RuntimeError("Unplanned path/subject library load")
        elif name=="subprocess.Popen":
            p=self.permitted
            allowed=(p is not None and p["kind"]=="worker" and p["consumed"]==0 and
                equal(list(args[1]),p["argv"]) and str(args[0])==p["argv"][0] and
                str(args[2])==p["cwd"] and equal(args[3],p["environment"]))
            self._record(name,args,"worker" if allowed else "rejected",bool(allowed))
            if not allowed:raise RuntimeError("Unplanned child/compiler/decoder process")
            p["consumed"]+=1
        elif name in ("os.system","os.fork","os.forkpty","os.posix_spawn","os.posix_spawnp"):
            self._record(name,args,"rejected",False);raise RuntimeError("Unplanned process primitive")
        elif name=="exec" and args:
            filename=getattr(args[0],"co_filename","")
            if any(filename.startswith(str(root)+"/") for root in self.roots) and filename not in self.allowed:
                self._record(name,(filename,),"rejected",False)
                raise RuntimeError("Unfrozen local source execution")


    @contextlib.contextmanager
    def _permit(self,kind,**fields):
        need(self.active and self.phase=="idle" and self.permitted is None,
             "Non-nested audited operation required")
        allowed=(kind=="worker" and self.mode=="run") or (kind=="subject" and self.mode=="acquire") or (
            kind=="host" and self.mode in ("acquire","host-preflight"))
        need(allowed,"Operation is not planned for this CLI mode")
        self.permitted={"kind":kind,"consumed":0,**fields};self.phase=kind
        failure=None
        try:yield
        except BaseException as error:
            failure=error;raise
        finally:
            count=self.permitted["consumed"];self.permitted=None;self.phase="idle"
            if failure is None:need(count==1,"Audited operation lacks one actual call attempt")
    def permit_subject_load(self):
        return self._permit("subject")
    def permit_host_load(self,path):
        need(path==LIBC_PATH,"Only the pinned host libc may be loaded")
        return self._permit("host",path=path)
    def permit_worker(self,argv,cwd,environment):
        return self._permit("worker",argv=list(argv),cwd=cwd,environment=environment)
    def finish(self,success):
        self.active=False
        try:self.stream.close()
        except BaseException:
            self.completed=False;raise
        self.completed=success
    def receipt(self):
        return {"scope_completed":self.completed,"active":self.active,
                **audit_counts(self.rows),"events":self.rows,"journal":read(self.path)[1]}
    def verify_saved_report(self,path,*,expected_mode):
        return verify_saved_outer(path,expected_mode=expected_mode,
                                  manifest_path=self.manifest_path,support=self.support)

def expected_scope(mode):
    return {"subject_library_load_attempts":2 if mode=="acquire" else 0,
            "host_library_load_attempts":86 if mode=="acquire" else 1 if mode=="host-preflight" else 0,
            "subprocess_attempts":1 if mode=="run" else 0,"rejected_attempts":0}
def verify_audit(receipt,mode,output):
    need(receipt["scope_completed"] is True and receipt["active"] is False,"Incomplete execution audit")
    raw,actual=read(output/"execution-events.jsonl")
    need(equal(actual,receipt["journal"]),"Audit journal identity differs")
    rows=[strict(line) for line in raw.splitlines()]
    need(equal(rows,receipt["events"]),"Audit event projection differs")
    counts=audit_counts(rows)
    need(equal({key:receipt[key] for key in counts},counts),"Audit counters differ from actual events")
    need(equal({key:counts[key] for key in expected_scope(mode)},expected_scope(mode)),
         "Actual subprocess/path-load scope differs")
    for row in rows:
        need(row["allowed"] is True,"Rejected operation in a successful outer")
        if row["classification"]=="system-handle":
            need(row["event"]=="ctypes.dlopen" and row["path"] is None and row["phase"]=="startup",
                 "System handle must be a separately observed startup load")
        elif row["classification"]=="host-load":
            need(row["event"]=="ctypes.dlopen" and row["path"]==LIBC_PATH and row["phase"]=="host",
                 "Wrong host path load")
        elif row["classification"]=="subject-load":
            need(row["event"]=="ctypes.dlopen" and type(row["path"]) is str and
                 re.fullmatch(r"/proc/self/fd/[0-9]+",row["path"]) is not None and row["phase"]=="subject",
                 "Wrong subject sealed path load")
        elif row["classification"]=="worker":
            need(row["event"]=="subprocess.Popen" and row["phase"]=="worker",
                 "Wrong process event")
    return counts


HOST_INPUTS={
 "/usr/include/x86_64-linux-gnu/bits/pthreadtypes.h":(3072,"c47d28c26504ebda1e15d82b9ae74d288c9d68e757c7f37456dc39b131131035"),
 "/usr/include/x86_64-linux-gnu/bits/pthreadtypes-arch.h":(1838,"adf5a36ccf71cf7252c97627b133285f53d3d66b499838bb717845dcd8d93571"),
 "/usr/include/x86_64-linux-gnu/bits/wordsize.h":(442,"716d8459074e2a082d65a28192b32eddbfd7587348372395b1c283a723ae4c18"),
 LIBC_PATH:(2125328,"18840a43bdeaf17ca5ff5d8f05c1faf72eba59697d0f272594fd35aa6d3a8e8a")}
def freeze_all(manifest_path,support,roles):
    failed_path=FAILED_OUTPUT/"report.json"
    raw,_=bound(failed_path,{"bytes":EVIDENCE["failed_build"][0],"sha256":EVIDENCE["failed_build"][1]})
    failed=strict(raw)
    frozen=freeze_original(failed,str(failed_path))
    manifest,manifest_identity,added=freeze_support(manifest_path,support)
    for path,row in added.items():
        need(path not in frozen,"Support source overlaps original evidence")
        frozen[path]=row
    for path,pin in HOST_INPUTS.items():
        _,frozen[path]=bound(Path(path),{"bytes":pin[0],"sha256":pin[1]})
    for role,row in roles.items():
        raw,actual=bound(Path(row["path"]),row)
        need(equal(actual,row),"Operation input changed")
        frozen[row["path"]]=actual
    return failed,manifest,manifest_identity,frozen

def canonical_argv(mode,support,manifest_path,roles,output):
    argv=[str(support/SUPPORT_NAMES[-1]),"--mode",mode,"--support-root",str(support),
          "--source-manifest",str(manifest_path)]
    if mode in ("run","acquire"):
        argv.extend(["--admission-report",roles["admission_report"]["path"],
                     "--host-preflight",roles["host_preflight"]["path"]])
    elif mode=="replay":
        argv.extend(["--campaign-report",roles["campaign_report"]["path"]])
    return argv+["--output",str(output)]

def verify_saved_outer(path,*,expected_mode,manifest_path,support):
    raw,_=read(Path(path));report=strict(raw);output=Path(report["output"])
    need(Path(path)==output/"report.json" and report["schema"]==SCHEMA and
         report["status"]=="PASS" and report["mode"]==expected_mode and
         type(report["exit"]) is int and report["exit"]==0 and
         type(report["pid"]) is int and report["pid"]>0,"Incomplete actual outer report")
    need(equal({key:report[key] for key in ("original_build_status","new_kernel_image",
              "default_runtime_adopted","finalization_errors")},
         {"original_build_status":"FAIL","new_kernel_image":False,
          "default_runtime_adopted":False,"finalization_errors":[]}),
         "Outer original failure/execution scope differs")
    need(report["support_root"]==str(support) and
         report["source_manifest"]["path"]==str(manifest_path),"Outer support binding differs")
    need(report["signals"]==[] and report["pending_signals_at_cutoff"]==[],
         "Cancelled outer cannot pass")
    failed,manifest,mid,frozen=freeze_all(manifest_path,support,report["operation_inputs"])
    need(equal(mid,report["source_manifest"]) and equal(frozen,report["frozen_inputs_before"]) and
         equal(frozen,report["frozen_inputs_after"]),"Complete original/support freeze differs")
    _,controller=read(support/SUPPORT_NAMES[-1])
    need(equal(controller,report["controller"]),"Outer controller source changed")
    _,python=bound(Path(report["python"]["path"]),failed["tools"]["external"]["python"])
    need(equal(python,report["python"]),"Outer interpreter identity changed")
    need(type(report["original_source_inputs"]) is int and report["original_source_inputs"]==122 and
         type(report["support_source_inputs"]) is int and report["support_source_inputs"]==11 and
         type(report["declared_original_artifacts"]) is int and report["declared_original_artifacts"]==1002,
         "Original source/artifact inventory counts changed")
    local=report["imported_local_files"]
    need(type(local) is list and local==sorted(set(local)) and set(local)<=set(frozen),
         "Unfrozen local imported module")
    counts=verify_audit(report["execution_audit"],expected_mode,output)
    result_raw,result_id=read(output/"result/report.json");result=strict(result_raw)
    expected_status="PLAN_ONLY" if expected_mode=="plan" else "HOST_GATE_PREFLIGHT_PASS" if expected_mode=="host-preflight" else "PASS"
    need(equal(result_id,report["result_report"]) and result["status"]==expected_status and
         report["result_observed_status"]==expected_status,"Outer result report differs")
    expected_roles={"run":{"admission_report","host_preflight"},
                    "acquire":{"admission_report","host_preflight"},
                    "replay":{"campaign_report","admission_report","host_preflight"}}.get(expected_mode,set())
    need(set(report["operation_inputs"])==expected_roles,"Operation input inventory differs")
    need(equal(report["argv"],canonical_argv(expected_mode,support,manifest_path,
               report["operation_inputs"],output)),"Outer canonical argv differs")
    if expected_mode=="run":
        roles=report["operation_inputs"];worker=output/"result/worker"
        argv=[report["python"]["path"],"-I","-S","-B",str(support/SUPPORT_NAMES[-1]),
              "--mode","acquire","--support-root",str(support),
              "--source-manifest",str(manifest_path),
              "--admission-report",roles["admission_report"]["path"],
              "--host-preflight",roles["host_preflight"]["path"],"--output",str(worker/"observed")]
        row=next(x for x in report["execution_audit"]["events"] if x["classification"]=="worker")
        need(equal({k:row[k] for k in ("executable","argv","cwd","environment")},
             {"executable":argv[0],"argv":argv,"cwd":str(support),
              "environment":{"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TMPDIR":str(worker)}}),
             "Audited worker argv/environment differs")
    elif expected_mode=="acquire":
        rows=[x for x in report["execution_audit"]["events"] if x["classification"]=="subject-load"]
        need([x["path"] for x in rows]==[result["libraries"][name]["sealed_path"] for name in ("candidate","original")],
             "Audited loads differ from actual independent sealed libraries")
    return report


def selected_inputs(args):
    paths={}
    if args.mode in ("run","acquire"):
        need(args.admission_report is not None and args.host_preflight is not None and
             args.campaign_report is None,"Run/acquire require admission plus host preflight")
        paths={"admission_report":args.admission_report,"host_preflight":args.host_preflight}
    elif args.mode=="replay":
        need(args.campaign_report is not None and args.admission_report is None and
             args.host_preflight is None,"Replay requires only the exact campaign report")
        raw,_=read(args.campaign_report);campaign=strict(raw)
        paths={"campaign_report":args.campaign_report,
               "admission_report":Path(campaign["context_admission"]["path"]),
               "host_preflight":Path(campaign["host_preflight"]["path"])}
    else:
        need(args.admission_report is None and args.host_preflight is None and
             args.campaign_report is None,"Unused operation arguments are not accepted")
    return {name:read(Path(path).absolute())[1] for name,path in paths.items()}
def run_contracts(module_name,output,expected_count):
    module=importlib.import_module(module_name)
    suite=unittest.defaultTestLoader.loadTestsFromModule(module)
    result=unittest.TextTestRunner(stream=sys.stderr,verbosity=2).run(suite)
    observed={"tests_run":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),
        "skipped":len(result.skipped),"expected_failures":len(result.expectedFailures),
        "unexpected_successes":len(result.unexpectedSuccesses),"successful":result.wasSuccessful()}
    need(type(expected_count) is int and expected_count>0,"Fixed positive contract count required")
    expected={"tests_run":expected_count,"failures":0,"errors":0,"skipped":0,
              "expected_failures":0,"unexpected_successes":0,"successful":True}
    accepted=equal(observed,expected)
    output.mkdir(parents=True,exist_ok=False)
    report={"schema":SCHEMA+".contracts","status":"PASS" if accepted else "FAIL",
            "module":module_name,"observed":observed,"planned_tests":expected_count}
    save(output/"report.json",report)
    need(accepted,"New focused contracts failed")
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode",required=True,
        choices=("plan","contracts","host-contracts","host-preflight","run","acquire","replay"))
    parser.add_argument("--support-root",type=Path,required=True)
    parser.add_argument("--source-manifest",type=Path,required=True)
    parser.add_argument("--admission-report",type=Path)
    parser.add_argument("--host-preflight",type=Path)
    parser.add_argument("--campaign-report",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"Use -I -S -B")
    need("ctypes" not in sys.modules,"Startup ctypes handle must be inside the audit")
    support=args.support_root.absolute();output=args.output.absolute()
    manifest_path=args.source_manifest.absolute()
    need(all(path==path.resolve(strict=False) for path in (support,output,manifest_path)),
         "Canonical paths without symlink or parent aliases required")
    need(support==Path(__file__).resolve().parents[1] and support!=FROZEN_ROOT and
         not output.is_relative_to(FROZEN_ROOT) and not output.is_relative_to(FAILED_OUTPUT) and
         not output.is_relative_to(support),"Separate source/evidence output required")
    roles=selected_inputs(args)
    need(equal(sys.argv,canonical_argv(args.mode,support,manifest_path,roles,output)),
         "Use the exact manifest command argument order")
    for row in roles.values():
        need(not output.is_relative_to(Path(row["path"]).parent),
             "Output cannot mutate an existing operation-evidence directory")
    output.mkdir(parents=True,exist_ok=False)
    report={"schema":SCHEMA,"status":"RUNNING","mode":args.mode,"output":str(output),
        "support_root":str(support),"argv":sys.argv,"pid":os.getpid(),
        "controller":read(Path(__file__).resolve())[1],
        "python":read(Path(sys.executable).resolve())[1],"operation_inputs":roles,
        "frozen_inputs_before":{},"frozen_inputs_after":{},"signals":[],
        "pending_signals_at_cutoff":[],"original_build_status":"FAIL",
        "new_kernel_image":False,"default_runtime_adopted":False}
    save(output/"report.json",report)
    observed=None;failure=None;installed={};began=time.monotonic_ns()
    def interrupted(number,frame):
        report["signals"].append({"signal":number,"monotonic_ns":str(time.monotonic_ns())})

    try:
        for number in SIGNALS:
            installed[number]=signal.getsignal(number);signal.signal(number,interrupted)
        failed,manifest,mid,frozen=freeze_all(manifest_path,support,roles)
        need(report["python"]["path"]==failed["tools"]["external"]["python"]["path"] and
             equal(report["python"]["bytes"],failed["tools"]["external"]["python"]["bytes"]) and
             report["python"]["sha256"]==failed["tools"]["external"]["python"]["sha256"],
             "Use the original fixed interpreter")
        report.update(source_manifest=mid,frozen_inputs_before=frozen,
            original_source_inputs=122,support_source_inputs=11,declared_original_artifacts=1002)
        save(output/"report.json",report)
        need(not report["signals"],"Cancelled before candidate import")
        sys.pycache_prefix=str(output/"never-bytecode-cache")
        sys.path.insert(0,str(support/"tests"))
        observed=ExecutionBoundary(output/"execution-events.jsonl",frozen,(support,FROZEN_ROOT),
                                   args.mode,manifest_path,support)
        observed.start()
        driver=importlib.import_module("test_x86_vfs_poll_zero_v1_dispatch_context_native")
        need(Path(driver.__file__).absolute()==support/SUPPORT_NAMES[7],"Wrong continuation module")
        driver.configure(observed,source_manifest=manifest_path,controller=Path(__file__).resolve(),
            host_preflight=None if "host_preflight" not in roles else roles["host_preflight"]["path"])
        observed.phase="idle"
        result_root=output/"result"
        if args.mode=="plan":
            result=driver.planned();result_root.mkdir()
            save(result_root/"report.json",result)
        elif args.mode=="contracts":
            result=run_contracts("test_x86_vfs_poll_zero_v1_dispatch_context_contract",result_root,
                                 manifest["contract_tests"]["continuation"])
        elif args.mode=="host-contracts":
            result=run_contracts("test_x86_vfs_poll_zero_v1_host_stack_gate",result_root,
                                 manifest["contract_tests"]["host"])
        elif args.mode=="host-preflight":
            with observed.permit_host_load(LIBC_PATH):
                result=driver.host.preflight(result_root)
            driver.host.verify_preflight(result_root/"report.json")
        elif args.mode=="run":
            result=driver.campaign(result_root,roles["admission_report"]["path"],
                                    roles["host_preflight"]["path"])
        elif args.mode=="acquire":
            result=driver.acquire(result_root,roles["admission_report"]["path"],
                                   roles["host_preflight"]["path"])
        else:
            result=driver.saved_replay(result_root,roles["campaign_report"]["path"])
        need(result["status"] in ("PASS","PLAN_ONLY","HOST_GATE_PREFLIGHT_PASS"),
             "Requested stage did not pass")
        report["result_report"]=read(result_root/"report.json")[1]

        _,_,_,after=freeze_all(manifest_path,support,roles)
        need(equal(after,frozen),"Original/support input changed across requested stage")
        report["frozen_inputs_after"]=after
        local=sorted({str(Path(module.__file__).absolute()) for module in list(sys.modules.values())
            if getattr(module,"__file__",None) and any(
                str(Path(module.__file__).absolute()).startswith(str(root)+"/")
                for root in (support,FROZEN_ROOT))})
        need(set(local)<=set(frozen),"Unfrozen local module imported")
        report["imported_local_files"]=local
        need(not report["signals"],"Cancelled during requested stage")
    except BaseException as error:
        failure=error;report.update(error=repr(error),traceback=traceback.format_exc())
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK,SIGNALS)
        report["pending_signals_at_cutoff"]=sorted(set(signal.sigpending())&set(SIGNALS))
        if (report["signals"] or report["pending_signals_at_cutoff"]) and failure is None:
            failure=InterruptedError("Cancelled before terminal cutoff");report["error"]=repr(failure)
        report["finalization_errors"]=[]
        if observed is not None:
            try:
                observed.finish(failure is None)
                report["execution_audit"]=observed.receipt()
                if failure is None:verify_audit(report["execution_audit"],args.mode,output)
            except BaseException as error:
                report["finalization_errors"].append({"phase":"execution-audit","error":repr(error)})
                if failure is None:failure=error;report["error"]=repr(error)
        result_path=output/"result/report.json"
        try:
            if result_path.exists():
                raw,row=read(result_path);report["result_report"]=row
                report["result_observed_status"]=strict(raw).get("status")
        except BaseException as error:
            report["finalization_errors"].append({"phase":"result-capture","error":repr(error)})
            if failure is None:failure=error;report["error"]=repr(error)
        report["elapsed_ns"]=str(time.monotonic_ns()-began)
        report["status"]="PASS" if failure is None else "FAIL"
        report["exit"]=0 if failure is None else 1
        save(output/"report.json",report)
        for number,handler in installed.items():signal.signal(number,handler)
        # Keep INT/TERM blocked after this standalone process's terminal cutoff.
    if failure is None:
        try:verify_saved_outer(output/"report.json",expected_mode=args.mode,
                               manifest_path=manifest_path,support=support)
        except BaseException as error:
            failure=error;report.update(status="FAIL",exit=1,
                failure_stage="final-file-only-outer-verification",
                error=repr(error),traceback=traceback.format_exc())
            save(output/"report.json",report)
    print(json.dumps({"schema":SCHEMA,"status":report["status"],"mode":args.mode,
        "result_report":str(output/"result/report.json"),"report":str(output/"report.json")},sort_keys=True))
    if failure is not None:raise SystemExit(1)

if __name__=="__main__":
    main()
