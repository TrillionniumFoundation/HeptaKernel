#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve existing elapsed source or native-support controls for ordinary CI."""
from __future__ import annotations
import argparse
import contextlib
import ctypes
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import traceback
import unittest

ROOT=Path(__file__).resolve().parents[1]
SUITES={
    "source":("test_linux_clocksource_elapsed_v1","ElapsedSourceTests",10),
    "native-support":("test_linux_clocksource_elapsed_v1_native","ElapsedNativeSourceTests",23),
}
FORBIDDEN={"subprocess.Popen","os.system","os.fork","os.forkpty","os.exec",
           "os.posix_spawn","os.posix_spawnp","pty.spawn","ctypes.dlopen",
           "ctypes.dlsym","ctypes.call_function","socket.__new__","socket.connect",
           "socket.getaddrinfo"}

def identity(path):
    before=path.stat()
    raw=path.read_bytes()
    after=path.stat()
    assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_mode)==(
        after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_mode)
    return {"path":str(path),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "mode":before.st_mode&0o777}

def write_json(path,value):
    with path.open("x",encoding="utf-8") as stream:
        json.dump(value,stream,sort_keys=True,indent=2)
        stream.write("\n")

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not sys.flags.optimize and __debug__
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite",required=True,choices=tuple(SUITES))
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    output=args.output.absolute()
    assert output.resolve()==output and not output.exists() and not output.is_symlink()
    assert not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output)
    os.umask(0o077)
    output.mkdir(parents=True,mode=0o700)
    temporary=output/"temporary"
    temporary.mkdir(mode=0o700)
    tempfile.tempdir=str(temporary)
    os.environ["TMPDIR"]=str(temporary)
    sys.pycache_prefix=str(output/"unused-bytecode")
    sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
    module_name,class_name,expected=SUITES[args.suite]
    source=ROOT/"tests"/(module_name+".py")
    driver_before=identity(Path(__file__).resolve())
    source_before=identity(source)
    blocked=[]
    def barrier(event,values):
        if event in FORBIDDEN:
            blocked.append({"event":event,"arguments":repr(values)})
            raise RuntimeError("Source controls forbid process, library and network execution")
    # Standard-library ctypes initialization happened before this hook and before
    # project imports. All project-phase library and process attempts are refused.
    sys.addaudithook(barrier)
    report={"schema":"heptakernel.clocksource-elapsed-ci-controls.v1","status":"FAIL",
            "suite":args.suite,"expected_tests":expected,"root":str(ROOT),
            "output":str(output),"driver_before":driver_before,
            "test_source_before":source_before,"blocked_events":blocked,
            "stdlib_ctypes_initialized_before_project_guard":True,
            "new_project_compilers":0,"new_project_library_loads":0,
            "new_project_native_calls":0,"isolation":{"isolated":True,"no_site":True,"no_bytecode":True}}
    result=None
    try:
        with (output/"controls.stdout").open("x",encoding="utf-8") as stdout,(
                output/"controls.stderr").open("x",encoding="utf-8") as stderr:
            with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                module=importlib.import_module(module_name)
                assert Path(module.__file__).resolve()==source
                case=getattr(module,class_name)
                suite=unittest.defaultTestLoader.loadTestsFromTestCase(case)
                assert suite.countTestCases()==expected
                result=unittest.TextTestRunner(stream=stderr,verbosity=2).run(suite)
        observations={}
        for field in ("OBSERVATIONS","MUTANTS","MODEL_WITNESSES","PARSER_REFUSALS"):
            if hasattr(module,field):
                rows=getattr(module,field)
                assert type(rows) is list
                path=output/(field.lower()+".jsonl")
                with path.open("x",encoding="utf-8") as stream:
                    for row in rows:
                        stream.write(json.dumps(row,sort_keys=True)+"\n")
                observations[field]={"rows":len(rows),**identity(path)}
        project_files={}
        for value in tuple(sys.modules.values()):
            location=getattr(value,"__file__",None)
            if location:
                path=Path(location).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    project_files[str(path.relative_to(ROOT))]=identity(path)
        report.update(tests_run=result.testsRun,failures=len(result.failures),
                      errors=len(result.errors),skipped=len(result.skipped),
                      observations=observations,loaded_project_files=project_files)
        assert result.testsRun==expected and not result.skipped
        assert identity(source)==source_before and identity(Path(__file__).resolve())==driver_before
        assert not blocked
        report["status"]="PASS" if result.wasSuccessful() else "FAIL"
    except BaseException as error:
        report.update(error=repr(error),traceback=traceback.format_exc())
        raise
    finally:
        report["streams"]={name:identity(output/name) for name in ("controls.stdout","controls.stderr") if (output/name).is_file()}
        write_json(output/"report.json",report)
    print(json.dumps({"status":report["status"],"suite":args.suite,"tests":result.testsRun,
                      "project_machine_execution":0},sort_keys=True))
    return 0 if report["status"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
