#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Acquire the unchanged current103 pathname-metadata native/static gates."""
from pathlib import Path
import hashlib, importlib, json, os, subprocess, sys, time, types

ROOT=Path("/home/qq/heptakernel-b6dee9659703/repo")
TASK=ROOT.parent
OUT=TASK/"path-stat-root-current103-r1"
BASELINE=TASK/"runtime101-r1/report.json"
NATIVE=TASK/"runtime101-r1/native/report.json"
PROFILES=TASK/"toolchains-v2/profiles"
PY=Path(sys.executable).resolve()
SOURCE_TESTS=(
 "test_disk_init_path_stat_root_successor_author",
 "test_disk_init_path_stat_root_current_support",
 "test_disk_init_path_stat_root_current_transport",
 "test_disk_init_path_stat_root_current_runtime_support",
 "test_disk_init_path_stat_root_current_boot_stack_support",
 "test_disk_init_path_stat_root_current_stack_controls_support",
)
def digest(raw): return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=digest(raw))
def write(path,value):
    path=Path(path);temp=path.with_name(path.name+".new")
    temp.write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n")
    temp.replace(path)
OUT.mkdir(parents=True,exist_ok=False)
(OUT/"logs").mkdir()
report=dict(schema="heptakernel.path-stat-root-current103-native-static-acquisition.v1",
 status="RUNNING",output=str(OUT),root=str(ROOT),driver=identity(__file__),
 python=identity(PY),baseline=identity(BASELINE),native=identity(NATIVE),
 stages=[],source_inputs={},guest_executions=0,native_owner_executions=0,
 actual_privileged_calls=0,default_runtime_integrated=False,runtime_qualified=False,
 full_linux_acceptance="HOLD")
def save():write(OUT/"report.json",report)
def stage(label,relative,args=(),stdout=None,timeout=1800):
    command=[str(PY),"-I","-S","-B",str(ROOT/relative),*map(str,args)]
    row=dict(name=label,command=command,cwd=str(ROOT),status="RUNNING",
             started_unix=time.time(),timeout_seconds=timeout,
             environment={"TMPDIR":str(TASK/"tmp")})
    report["stages"].append(row);save();print("START",label,flush=True)
    stdout=Path(stdout or OUT/"logs"/(label+".stdout"))
    stderr=OUT/"logs"/(label+".stderr")
    started=time.monotonic()
    try:
        with stdout.open("wb") as out,stderr.open("wb") as err:
            result=subprocess.run(command,cwd=ROOT,env=os.environ.copy(),
                                  stdout=out,stderr=err,timeout=timeout)
        row.update(exit_code=result.returncode,status="PASS" if result.returncode==0 else "FAIL")
        if result.returncode:raise RuntimeError(label+" exited "+str(result.returncode))
    except BaseException as error:
        row.update(status="FAIL",error=repr(error));raise
    finally:
        row.update(seconds=time.monotonic()-started)
        if stdout.exists():row["stdout"]=identity(stdout)
        if stderr.exists():row["stderr"]=identity(stderr)
        save();print(row["status"],label,flush=True)
try:
    sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
    successor=importlib.import_module("disk_init_path_stat_root_successor_build_support")
    author=importlib.import_module("author_disk_init_path_stat_root_current")
    transport=importlib.import_module("check_disk_init_path_stat_root_current_transport")
    controls=importlib.import_module("author_disk_init_path_stat_root_current_controls")
    modules=[successor,author,transport,controls]
    modules += [importlib.import_module(name) for name in SOURCE_TESTS]
    native=json.loads(NATIVE.read_bytes())
    paths={Path(row["path"]).resolve() for row in native["source_inputs"].values()}
    paths.update(successor.source_paths());paths.update(author.source_paths())
    paths.update(transport.source_paths())
    if hasattr(controls,"source_paths"):paths.update(controls.source_paths())
    pending=list(modules);seen=set()
    while pending:
        module=pending.pop()
        if id(module) in seen:continue
        seen.add(id(module));file=getattr(module,"__file__",None)
        if not file:continue
        path=Path(file).resolve()
        if not path.is_relative_to(ROOT):continue
        paths.add(path)
        for value in vars(module).values():
            if isinstance(value,types.ModuleType):pending.append(value)
            elif callable(value):
                owner=sys.modules.get(getattr(value,"__module__",""))
                if owner is not None:pending.append(owner)
    for path in sorted(paths):
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink()
        name=str(path.relative_to(ROOT));raw=path.read_bytes()
        dest=OUT/"input-sources"/name;dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(raw);report["source_inputs"][name]=identity(path)
    report["source_input_count"]=len(paths);save()
    for name in SOURCE_TESTS:
        stage("source-"+name,"tests/"+name+".py",("-v",))
    stage("baseline101-verify","tools/build_disk_init_runtime.py",("--verify-only",BASELINE))
    stage("candidate-native","tests/disk_init_getcwd_owned_frame_build_support.py",
          ("--user-views-compiler-dir",PROFILES/"user-views","--output",OUT/"candidate"))
    stage("successor-native","tests/disk_init_path_stat_root_successor_build_support.py",
          ("--disjoint-compiler-dir",PROFILES/"disjoint",
           "--user-views-compiler-dir",PROFILES/"user-views","--output",OUT/"successor"))
    stage("selection","tests/disk_init_getcwd_owned_selection_support.py",
          ("--original-report",native["preserved_vm_runtime_report"]["path"],
           "--candidate-report",OUT/"candidate/report.json",
           "--ordinary-report",native["usercopy_providers_report"]["path"],
           "--transfer-report",native["usercopy_transfer_report"]["path"]),
          stdout=OUT/"selection.json")
    stage("image103","tests/disk_init_path_stat_root_current_support.py",
          ("--original-report",NATIVE,"--selection-report",OUT/"selection.json",
           "--successor-report",OUT/"successor/report.json","--output",OUT/"image"))
    stage("transport103","tools/check_disk_init_path_stat_root_current_transport.py",
          ("--image-report",OUT/"image/link-report.json","--output",OUT/"transport"))
    stage("boot-controls","tests/test_disk_init_path_stat_root_current_boot_stack.py",
          ("--image-report",OUT/"image/link-report.json","--transport-report",OUT/"transport/report.json",
           "--output",OUT/"boot-controls"))
    for profile in ("syscall","fault"):
        stage(profile+"-controls","tests/test_disk_init_path_stat_root_current_stack_controls.py",
              ("--profile",profile,"--image-report",OUT/"image/link-report.json",
               "--transport-report",OUT/"transport/report.json","--output",OUT/(profile+"-controls")))
    for label,script,switch,path in (
      ("candidate-replay","tests/disk_init_getcwd_owned_frame_build_support.py","--verify-report",OUT/"candidate/report.json"),
      ("successor-replay","tests/disk_init_path_stat_root_successor_build_support.py","--verify-only",OUT/"successor/report.json"),
      ("selection-replay","tests/disk_init_getcwd_owned_selection_support.py","--verify-report",OUT/"selection.json"),
      ("image-replay","tests/disk_init_path_stat_root_current_support.py","--verify-only",OUT/"image/link-report.json"),
      ("transport-replay","tools/check_disk_init_path_stat_root_current_transport.py","--verify-only",OUT/"transport/report.json"),
      ("boot-controls-replay","tests/test_disk_init_path_stat_root_current_boot_stack.py","--verify-only",OUT/"boot-controls/report.json"),
      ("syscall-controls-replay","tests/test_disk_init_path_stat_root_current_stack_controls.py","--verify-only",OUT/"syscall-controls/report.json"),
      ("fault-controls-replay","tests/test_disk_init_path_stat_root_current_stack_controls.py","--verify-only",OUT/"fault-controls/report.json"),
    ):stage(label,script,(switch,path))
    for name,row in report["source_inputs"].items():
        assert identity(row["path"])==row,("source changed",name)
        assert (OUT/"input-sources"/name).read_bytes()==Path(row["path"]).read_bytes(),name
    candidate=json.loads((OUT/"candidate/report.json").read_bytes())
    successor=json.loads((OUT/"successor/report.json").read_bytes())
    image=json.loads((OUT/"image/link-report.json").read_bytes())
    proof=json.loads((OUT/"transport/report.json").read_bytes())
    assert candidate["identical_native_compiles"]==2
    assert sum(v["identical_native_compiles"] for v in successor["objects"].values())==4
    assert image["linked_object_count"]==103 and proof["status"]=="PASS"
    report.update(status="PASS",all_source_bytes_reread=True,
        hia_compiler_invocations=6,preserved_object_count=101,appended_object_count=2,
        linked_object_count=103,original_transport_bindings=proof["proof"]["original_transport_bindings"],
        observer_calls=proof["proof"]["observer_calls"],static_stack_proofs=4,
        candidate_report=identity(OUT/"candidate/report.json"),
        successor_report=identity(OUT/"successor/report.json"),
        selection_report=identity(OUT/"selection.json"),
        image_report=identity(OUT/"image/link-report.json"),
        transport_report=identity(OUT/"transport/report.json"),
        boot_controls_report=identity(OUT/"boot-controls/report.json"),
        syscall_controls_report=identity(OUT/"syscall-controls/report.json"),
        fault_controls_report=identity(OUT/"fault-controls/report.json"))
except BaseException as error:
    report.update(status="FAIL",error=repr(error));raise
finally:
    save()
