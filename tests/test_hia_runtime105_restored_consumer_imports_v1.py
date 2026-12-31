#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the exact restored-consumer import closure without provider or guest execution."""
from __future__ import annotations
import argparse,ast,hashlib,json,os,subprocess,sys,time
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1]
WORKFLOW=".github/workflows/hia-runtime105-failed-guest-resume-v1.yml"
HELPER="tools/restore_hia_runtime105_failed_diagnostic_v1.py"
STRICT="tools/restore_hia_runtime105_checkpoint_v1.py"
TEST="tests/test_disk_init_user_entry_restored_clock_v1.py"
SCHEMA="heptakernel.runtime105-restored-consumer-import-regression.v1"
CHILD=r'''import hashlib,json,runpy,sys
from pathlib import Path
root=Path(sys.argv[1]).resolve(strict=True)
def guard(event,args):
    if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","os.system","os.exec","os.posix_spawn","os.spawn","os.fork","os.forkpty","socket.connect","socket.bind"):
        raise AssertionError("import-only execution guard: "+event)
sys.addaudithook(guard)
namespace=runpy.run_path(str(root/"tests/test_disk_init_user_entry_restored_clock_v1.py"),run_name="import_closure_probe")
assert namespace["OUTCOMES"]==[]
assert "disk_init_user_entry_runtime_provider_v1" not in sys.modules
assert "run_disk_init_user_entry_restored_runtime_v1" not in sys.modules
loaded={}
for name,module in tuple(sys.modules.items()):
    value=getattr(module,"__file__",None)
    if value:
        path=Path(value).resolve()
        if path.is_relative_to(root):
            raw=path.read_bytes();loaded[name]=dict(path=str(path.relative_to(root)),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
required={"author_disk_init_user_entry_restored_runner_v1","disk_init_user_entry_restored_clock_v1",
 "restore_hia_runtime105_failed_guest_diagnostic_v1","restore_hia_runtime105_checkpoint_v1",
 "restore_hia_runtime105_failed_diagnostic_v1"}
assert set(loaded)==required,(set(loaded),required)
print(json.dumps(dict(status="COMPLETE_CLOCK_TEST_MODULE_IMPORTED",local_imports=loaded,
 clock_checks_executed=False,namespace_probe_executed=False,full_provider_executed=False,
 new_hia_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0),sort_keys=True))
'''
def identity(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def additions(path):
    source=Path(path).read_text()
    begin="          additions=(";end="          installed={}"
    assert source.count(begin)==source.count(end)==1
    code=source[source.index(begin):source.index(end)]
    assert all(line.startswith("          ") for line in code.splitlines() if line)
    tree=ast.parse("\n".join(line[10:] for line in code.splitlines()))
    assert len(tree.body)==1 and isinstance(tree.body[0],ast.Assign)
    assert len(tree.body[0].targets)==1 and isinstance(tree.body[0].targets[0],ast.Name) and tree.body[0].targets[0].id=="additions"
    names=ast.literal_eval(tree.body[0].value)
    assert type(names) is tuple and len(names)==len(set(names))
    for name in names:
        value=PurePosixPath(name)
        assert str(value)==name and not value.is_absolute() and ".." not in value.parts
        assert value.parts[0] in ("tools","tests") and name.endswith(".py")
    assert TEST in names and STRICT not in names
    return names
def execute(candidate,baseline,workflow,output):
    assert __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    candidate,baseline,workflow,output=map(lambda p:Path(p).resolve(),(candidate,baseline,workflow,output))
    assert not os.path.lexists(output)
    output.mkdir(parents=True,mode=0o700)
    names=additions(workflow)
    inputs={name:identity(candidate/name) for name in names}
    inputs["baseline:"+STRICT]=identity(baseline/STRICT)
    inputs["workflow"]=identity(workflow);inputs["test"]=identity(Path(__file__))
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),workflow_additions=list(names),inputs=inputs,
      python=identity(sys.executable),python_version=sys.version,commands=[],
      full_clock_regression_executed=False,namespace_probe_executed=False,full_provider_executed=False,
      new_hia_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0,
      original_reports_rewritten=False,full_linux_acceptance="HOLD")
    def save():(output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    def probe(label,selected):
        stage=output/label;stage.mkdir(mode=0o700)
        copied={}
        for name in (STRICT,*selected):
            original=baseline/name if name==STRICT else candidate/name
            target=stage/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=original.read_bytes();target.write_bytes(raw);target.chmod(0o644)
            assert target.read_bytes()==raw;copied[name]=identity(target)
        argv=[sys.executable,"-I","-S","-B","-c",CHILD,str(stage)]
        (output/(label+".argv.json")).write_text(json.dumps(argv)+"\n")
        began=time.monotonic_ns();process=subprocess.run(argv,cwd=stage,capture_output=True,timeout=30)
        streams={}
        for kind,raw in (("stdout",process.stdout),("stderr",process.stderr)):
            target=output/(label+"."+kind);target.write_bytes(raw);streams[kind]=identity(target)
        (output/(label+".exitcode")).write_text(str(process.returncode)+"\n")
        row=dict(label=label,argv=argv,cwd=str(stage),sources=copied,exit=process.returncode,
          elapsed_ns=time.monotonic_ns()-began,**streams)
        report["commands"].append(row);save()
        assert all(identity(stage/name)==value for name,value in copied.items())
        return process
    save()
    try:
        missing=probe("historical-missing-helper",tuple(name for name in names if name!=HELPER))
        assert missing.returncode==1 and not missing.stdout
        assert b"ModuleNotFoundError: No module named 'restore_hia_runtime105_failed_diagnostic_v1'" in missing.stderr
        selected=probe("selected-workflow",names)
        assert selected.returncode==0,("selected workflow import failed",selected.returncode,selected.stderr.decode())
        imported=json.loads(selected.stdout);assert imported["status"]=="COMPLETE_CLOCK_TEST_MODULE_IMPORTED"
        assert selected.stderr==b""
        assert all(identity(candidate/name)==value for name,value in inputs.items() if name in names)
        assert identity(baseline/STRICT)==inputs["baseline:"+STRICT]
        assert identity(workflow)==inputs["workflow"] and identity(__file__)==inputs["test"]
        report.update(status="IMPORT_CLOSURE_PASS",historical_missing_dependency_reproduced=True,
          complete_clock_test_module_imported=True,local_imports=imported["local_imports"],
          source_inputs_unchanged=True)
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:save()
    return report
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate",type=Path,default=ROOT)
    parser.add_argument("--baseline",type=Path,default=ROOT)
    parser.add_argument("--workflow",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    workflow=args.workflow or args.candidate/WORKFLOW
    result=execute(args.candidate,args.baseline,workflow,args.output)
    print(json.dumps({key:result[key] for key in ("schema","status","historical_missing_dependency_reproduced",
      "complete_clock_test_module_imported","full_clock_regression_executed","new_guest_executions")},sort_keys=True))
if __name__=="__main__":main()
