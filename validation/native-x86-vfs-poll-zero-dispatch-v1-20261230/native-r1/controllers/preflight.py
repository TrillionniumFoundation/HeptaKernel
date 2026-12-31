#!/usr/bin/env python3
import hashlib,importlib.util,json,os,pathlib,stat,sys,time,traceback
ROOT=pathlib.Path("/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1")
WORK=ROOT/"worktree"
raw=(ROOT/"input-manifest.json").read_bytes()
if hashlib.sha256(raw).hexdigest()!="0495eb5396c74cd09a94d9a54a533336f3c4eb575bd9eb48fce28ae00c2487db":raise ValueError("frozen manifest pin")
manifest=json.loads(raw)
def identity(path):
    path=pathlib.Path(path)
    data=path.read_bytes();s=path.stat()
    return {"path":str(path),"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest(),"mode":stat.S_IMODE(s.st_mode)}
def frozen():
    rows=[]
    for row in manifest["source_files"]+manifest["qualified_files"]+manifest["external_tools"]:
        p=pathlib.Path(row["path"])
        if not p.is_absolute():p=WORK/p
        a=identity(p)
        if any(a[k]!=row[k] for k in ("bytes","sha256","git_blob","mode")):raise ValueError("frozen input differs: "+str(p))
        rows.append(a)
    return rows
events=[]
def guard(name,args):
    if name in ("subprocess.Popen","os.system","os.posix_spawn","os.exec","ctypes.call_function"):
        events.append({"event":name,"rejected":True});raise RuntimeError("preflight execution denied: "+name)
    if name=="ctypes.dlopen":
        events.append({"event":name,"process_image":args[0] is None,"rejected":args[0] is not None})
        if args[0] is not None:raise RuntimeError("preflight target library denied")
sys.addaudithook(guard)
OUT=ROOT/"preflight-r1";OUT.mkdir(mode=0o700)
report={"schema":"heptakernel.poll0.dispatch-first-input-preflight.v1","status":"RUNNING","manifest":identity(ROOT/"input-manifest.json"),"candidate_driver_imported":False}
def save():
    tmp=OUT/"report.tmp"
    with tmp.open("x") as f:json.dump(report,f,indent=2,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
    os.replace(tmp,OUT/"report.json")
save();began=time.monotonic()
try:
    before=frozen()
    path=WORK/"tests/test_x86_vfs_poll_zero_v1_dispatch_native.py"
    spec=importlib.util.spec_from_file_location("poll0_dispatch_first_preflight_subject",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    report["candidate_driver_imported"]=True
    actual=module.inputs()
    wanted={r["path"]:r for r in manifest["source_files"]}
    if set(actual)!=set(wanted):raise ValueError("dynamic source closure differs from static freeze: "+repr(sorted(set(actual)^set(wanted))))
    for name,row in wanted.items():
        if any(actual[name][k]!=row[k] for k in ("bytes","sha256","mode")):raise ValueError("dynamic source identity: "+name)
    report["source_check"]=module.check_source()
    report["runtime_identity"]=module.runtime_identity()
    report["planned_inventory"]=module.planned()
    report["compiler_metadata"]=module.tools_snapshot("/tmp/heptakernel-0095-poll0-desktop-tools-restored-r1/qualified-tools/core/native-compiler-rebuilt-2","/tmp/heptakernel-0095-poll0-desktop-tools-restored-r1/qualified-tools/views","/tmp/heptakernel-0095-poll0-subviews-tools-r1/restored","/tmp/heptakernel-0095-poll0-desktop-tools-restored-r1/qualified-tools/disjoint")
    after=frozen()
    if before!=after:raise ValueError("inputs changed")
    report.update(status="PASS",source_inputs=actual,source_count=len(actual),source_bytes=sum(r["bytes"] for r in actual.values()),qualified_count=len(manifest["qualified_files"]),all_input_bytes_and_modes_unchanged=True,compiler_processes=0,target_calls=0,target_library_loads=0,decoder_processes=0,guest_boots=0,source_VM_calls=0,contract_tests=0)
except BaseException as e:
    report.update(status="FAIL",error=repr(e),traceback=traceback.format_exc());raise
finally:
    report["audit_events"]=events;report["elapsed_seconds"]=time.monotonic()-began;save()
    print(json.dumps({k:report[k] for k in ("status","source_count","source_bytes","error") if k in report},sort_keys=True))
