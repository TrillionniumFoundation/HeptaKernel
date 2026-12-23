"""Run the frozen clocksource limits source and interpreter suites."""
import argparse
import builtins
import contextlib
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback
import unittest

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def stable(path):
    assert path.is_absolute() and path.resolve(strict=True)==path
    before=path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and not path.is_symlink()
    raw=path.read_bytes()
    after=path.lstat()
    for key in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns"):
        assert getattr(before,key)==getattr(after,key)
    return raw,{**identity(raw),"mode":stat.S_IMODE(before.st_mode)}

def write(path,raw):
    with path.open("xb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    path.chmod(0o644)
    assert path.read_bytes()==raw
    return identity(raw)

def emit(path,value):
    return write(path,(json.dumps(value,sort_keys=True,indent=2)+"\n").encode())

def inventory(root,pins):
    found=set()
    for directory,dirs,names in os.walk(root,followlinks=False):
        for name in dirs:
            path=Path(directory)/name
            assert path.is_dir() and not path.is_symlink()
        for name in names:
            path=Path(directory)/name
            assert path.is_file() and not path.is_symlink()
            found.add(path.relative_to(root).as_posix())
    assert found==set(pins)
    rows={}
    for name,pin in sorted(pins.items()):
        raw,row=stable(root/name)
        assert row==pin,(name,row,pin)
        rows[name]=row
    return rows

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not sys.flags.optimize and __debug__
    p=argparse.ArgumentParser()
    for name in ("root","inventory","inventory-sha256","driver-sha256","output"):
        p.add_argument("--"+name,required=True)
    args=p.parse_args()
    root,output=Path(args.root),Path(args.output)
    assert root.is_absolute() and root.resolve(strict=True)==root
    assert output.is_absolute() and output.parent.resolve(strict=True)==output.parent
    assert not output.exists() and not output.is_symlink()
    assert not output.is_relative_to(root) and not root.is_relative_to(output)
    driver,driver_id=stable(Path(__file__).resolve())
    manifest,manifest_id=stable(Path(args.inventory))
    assert driver_id["sha256"]==args.driver_sha256
    assert manifest_id["sha256"]==args.inventory_sha256
    data=json.loads(manifest);pins=data["sources"]
    assert data["source_root"]==str(root) and len(pins)==28
    os.umask(0o077);output.mkdir(mode=0o700)
    write(output/"executed-driver.py",driver)
    write(output/"exact-inputs.json",manifest)
    before=inventory(root,pins)
    snapshot=output/"inputs";snapshot.mkdir(mode=0o700)
    for name,pin in sorted(pins.items()):
        path=snapshot/name;path.parent.mkdir(parents=True,exist_ok=True)
        raw,row=stable(root/name);assert row==pin
        write(path,raw);path.chmod(pin["mode"]);assert stable(path)[1]==pin
    work=output/"source-refusals";work.mkdir(mode=0o700)
    temporary=output/"temporary";temporary.mkdir(mode=0o700)
    os.environ["HEPTA_CLOCK_LIMITS_CONTROL_WORK"]=str(work)
    os.environ["TMPDIR"]=str(temporary)
    report={"schema":"heptakernel.clocksource-limits-source-controls.v1","status":"RUNNING",
            "source_context_commit":data["source_context_commit"],"source_root":str(root),
            "driver":driver_id,"input_manifest":manifest_id,"source_inputs":before,
            "source_inventory_count":28,"source_refusal_workspace":str(work),"TMPDIR":str(temporary),"argv":sys.argv,"started_time_ns":time.time_ns(),
            "python":{"version":sys.version,"isolated":True,"no_site":True,"bytecode_disabled":True},
            "new_machine_execution":{"compiler":0,"decoder":0,"gate":0,"load":0,"native_call":0,"guest":0}}
    emit(output/"initial-report.json",report)
    active={"on":False};blocked=[];reads=set()
    project_python={name for name in pins if name.endswith(".py")}
    forbidden={"ctypes","cffi","socket","multiprocessing","mmap","subprocess","linux_time64_native"}
    original_import=builtins.__import__
    def deny(kind,value):
        blocked.append({"event":kind,"arguments":repr(value)})
        raise RuntimeError(("source-only execution boundary",kind,value))
    def guarded_import(name,globals=None,locals=None,fromlist=(),level=0):
        if active["on"] and name.split(".")[0] in forbidden:
            deny("import",name)
        return original_import(name,globals,locals,fromlist,level)
    def audit(event,values):
        if not active["on"]:
            return
        if event.startswith(("subprocess.","ctypes.","socket.","os.exec","os.spawn","os.posix_spawn")) or event in {"os.system","os.fork","os.forkpty","pty.spawn"}:
            deny(event,values)
        if event=="import" and values and str(values[0]).split(".")[0] in forbidden:
            deny(event,values[0])
        if event=="exec" and values:
            location=Path(values[0].co_filename)
            if location.is_absolute() and location.is_relative_to(root):
                if location.relative_to(root).as_posix() not in project_python:
                    deny("undeclared project code",str(location))
        if event=="open" and values and isinstance(values[0],(str,bytes,os.PathLike)):
            path=Path(os.path.abspath(os.fsdecode(values[0])))
            mode=values[1] if len(values)>1 else ""
            flags=values[2] if len(values)>2 and type(values[2]) is int else 0
            writing=bool(flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND))
            writing=writing or (isinstance(mode,str) and any(x in mode for x in "wax+"))
            if writing and not path.is_relative_to(output):
                deny("write outside output",str(path))
            if path.is_relative_to(root):
                relative=path.relative_to(root).as_posix()
                if writing or relative not in pins:
                    deny("undeclared source IO",relative)
                reads.add(relative)
        if event=="os.chdir":
            deny(event,values)
        if event in {"os.remove","os.rename","os.mkdir","os.rmdir","os.chmod","os.truncate","os.link","os.symlink"}:
            targets=(values[:2] if event in {"os.rename","os.link","os.symlink"} else values[:1])
            for target in targets:
                if isinstance(target,(str,bytes,os.PathLike)):
                    path=Path(os.path.abspath(os.fsdecode(target)))
                    if not path.is_relative_to(output):
                        deny("mutation outside output",(event,str(path)))
    sys.pycache_prefix=str(output/"unused-bytecode")
    sys.path[:0]=[str(root/"tests"),str(root/"tools")]
    module=None;author_module=None;result=None
    try:
        assert not forbidden.intersection(sys.modules)
        sys.addaudithook(audit);builtins.__import__=guarded_import;active["on"]=True
        with (output/"controls.stdout").open("w") as stdout,(output/"controls.stderr").open("w") as stderr:
            with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                author_module=importlib.import_module("test_author_linux_clocksource_limits_v1")
                module=importlib.import_module("test_linux_clocksource_limits_v1")
                author_suite=unittest.defaultTestLoader.loadTestsFromTestCase(author_module.ClocksourceLimitsAuthorControls)
                model_suite=unittest.defaultTestLoader.loadTestsFromTestCase(module.ClocksourceLimitsControls)
                assert author_suite.countTestCases()==10 and model_suite.countTestCases()==16
                suite=unittest.TestSuite((author_suite,model_suite))
                assert suite.countTestCases()==26
                result=unittest.TextTestRunner(stream=stderr,verbosity=2).run(suite)
        report["tests_run"]=result.testsRun
        report["test_failures"]=[{"test":str(t),"traceback":msg} for t,msg in result.failures]
        report["test_errors"]=[{"test":str(t),"traceback":msg} for t,msg in result.errors]
        report["skipped"]=[{"test":str(t),"reason":msg} for t,msg in result.skipped]
        report["functional_source_reads"]=sorted(reads)
        report["loaded_project_modules"]={}
        for name,item in sorted(sys.modules.items()):
            location=getattr(item,"__file__",None)
            if location and Path(location).is_absolute() and Path(location).is_relative_to(root):
                relative=Path(location).relative_to(root).as_posix()
                assert relative in project_python
                report["loaded_project_modules"][name]={"path":relative,**pins[relative]}
        assert result.wasSuccessful() and result.testsRun==26 and not result.skipped
        assert len(module.CORPUS_OBSERVATIONS)==4910
        assert len(module.MUTANT_OBSERVATIONS)==22 and len(module.GOLDEN_OBSERVATIONS)==83
        assert len(module.DIVIDER_OBSERVATIONS)==81 and len(module.LITERAL_GOLDENS)==20
        assert len(module.PARSER_OBSERVATIONS)==22 and len(author_module.SOURCE_REFUSALS)==6
        assert len(module.MODEL_WITNESSES)==7
        report["test_groups"]={"author_source":10,"model_interpreter":16}
        assert not blocked and not forbidden.intersection(sys.modules)
        report["status"]="PASS"
    except BaseException:
        report["status"]="FAIL"
        report["exception"]=traceback.format_exc()
    finally:
        active["on"]=False;builtins.__import__=original_import
    report["blocked_events"]=blocked
    report.setdefault("functional_source_reads",sorted(reads))
    try:
        after=inventory(root,pins)
        report["source_inputs_after"]=after
        report["all_source_bytes_modes_unchanged"]=before==after
    except BaseException:
        report["after_inventory_error"]=traceback.format_exc()
        report["status"]="FAIL"
    report["evidence"]={}
    if module is not None:
        groups=[("corpus-observations.jsonl","CORPUS_OBSERVATIONS"),
                ("literal-goldens.jsonl","GOLDEN_OBSERVATIONS"),
                ("text-mutants.jsonl","MUTANT_OBSERVATIONS"),
                ("divider-states.jsonl","DIVIDER_OBSERVATIONS"),
                ("properties.jsonl","PROPERTY_OBSERVATIONS"),
                ("parser-refusals.jsonl","PARSER_OBSERVATIONS"),
                ("wrong-algorithm-witnesses.jsonl","MODEL_WITNESSES")]
        for filename,attribute in groups:
            values=getattr(module,attribute)
            path=output/filename
            with path.open("xb") as stream:
                for item in values:
                    stream.write((json.dumps(item,sort_keys=True)+"\n").encode())
                stream.flush();os.fsync(stream.fileno())
            path.chmod(0o644)
            raw,pin=stable(path)
            assert len(raw.splitlines())==len(values)
            report["evidence"][attribute]={"path":str(path),**pin,"rows":len(values)}
        report["text_interpreter_counters"]=module.vm.COUNTERS
        report["literal_goldens"]=len(module.LITERAL_GOLDENS)
        if author_module is not None:
            report["source_refusals"]=author_module.SOURCE_REFUSALS
    for name in ("controls.stdout","controls.stderr"):
        path=output/name
        if path.exists():
            report.setdefault("streams",{})[name]=stable(path)[1]
    report["finished_time_ns"]=time.time_ns()
    emit(output/"report.json",report)
    print(json.dumps({"status":report["status"],"tests":report.get("tests_run",0),
                      "case_vectors":report.get("evidence",{}).get("CORPUS_OBSERVATIONS",{}).get("rows",0),
                      "report":str(output/"report.json"),"machine_execution":0},sort_keys=True))
    return 0 if report["status"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
