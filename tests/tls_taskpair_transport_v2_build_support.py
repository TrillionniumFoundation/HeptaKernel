#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile unchanged raw capture/entry/setup and CR3 switch for retained TLS v2."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import shutil
import subprocess
import sys
if sys.flags.optimize or not __debug__:raise SystemExit("native transport identity requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_syscall_capture as capture
import bootstrap_hia_kernel as kernel
import bootstrap_hia_user_frame as user
from disk_init_tls_capture_binding_build_support import sha,identity,elf

SCHEMA="heptakernel.tls-taskpair-transport-v2-native.v1"
SPECS=(("capture","src/x86_native_syscall_dispatch.hepta","native_syscall_capture","capture"),
       ("gs","src/disk_init_syscall_gs.hepta","native_syscall_gs","kernel"),
       ("setup","src/disk_init_syscall_setup.hepta","native_syscall_setup","kernel"),
       ("enter",None,"native_enter_user","frame"),
       ("cr3","src/x86_cr3_switch.hepta","native_tls_pair_cr3_switch","kernel"))


def qualification(directories):
    return dict(capture=capture.validate_compiler(Path(directories["capture"])),
                kernel=kernel.validate_compiler(Path(directories["kernel"])),
                frame=user.validate_compiler(Path(directories["frame"])))


def sources():
    paths={ROOT/path for _,path,_,_ in SPECS if path}
    queue=[Path(__file__).resolve(),Path(capture.__file__).resolve(),
           Path(kernel.__file__).resolve(),Path(user.__file__).resolve(),
           ROOT/"tests/disk_init_tls_capture_binding_build_support.py"]
    # Deterministic local Python import closure; unrelated modules imported by a
    # later saved verifier cannot silently change this input set.
    while queue:
        p=queue.pop()
        if p in paths:continue
        assert p.is_relative_to(ROOT)
        paths.add(p)
        for node in ast.walk(ast.parse(p.read_bytes())):
            if isinstance(node,ast.Import):
                names=[alias.name for alias in node.names];bases=(ROOT/"tools",ROOT/"tests",ROOT)
            elif isinstance(node,ast.ImportFrom):
                prefix=node.module or "";names=[prefix] if prefix else []
                names += [prefix+"."+alias.name if prefix else alias.name for alias in node.names if alias.name!="*"]
                base=p.parent
                for _ in range(max(0,node.level-1)):base=base.parent
                bases=(base,) if node.level else (ROOT/"tools",ROOT/"tests",ROOT)
            else:continue
            for name in names:
                relative=Path(*name.split("."))
                for base in bases:
                    candidates=(base/relative.with_suffix(".py"),base/relative/"__init__.py")
                    found=next((item.resolve() for item in candidates if item.is_file()),None)
                    if found is not None:
                        if found.is_relative_to(ROOT) and found not in paths:queue.append(found)
                        break
    for p in (capture.LOCK,capture.OVERLAY,kernel.LOCK,user.LOCK,user.OVERLAY,user.BASE_LOCK):
        paths.add(Path(p).resolve())
    return sorted(paths)


def raw_source(path):
    return (ROOT/path).read_bytes() if path else user.load_overlay().program()


def compile_object(output,role,source,compiler,symbol):
    directory=output/role;directory.mkdir()
    (directory/"source.hepta").write_bytes(source)
    producer=identity(compiler);runs=[];objects=[]
    for generation in range(2):
        result=subprocess.run([str(compiler)],input=source,env={"PATH":""},capture_output=True,timeout=120)
        stdout,stderr=(directory/f"compile-{generation}.{stream}" for stream in ("stdout","stderr"))
        stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
        runs.append(dict(command=[str(compiler)],environment={"PATH":""},returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr)))
        assert result.returncode==0 and not result.stderr and result.stdout.startswith(b"\x7fELF")
        objects.append(result.stdout)
    assert objects[0]==objects[1]
    original,aliased=directory/"subject.o",directory/"linked.o";original.write_bytes(objects[0])
    parsed=elf(objects[0])
    assert not any(row["name"] and row["section"]==0 for row in parsed["records"])
    assert parsed["sections"].get(".rela.text",dict(size=0))["size"]==0
    assert "f0" in parsed["symbols"]
    command=[identity(shutil.which("objcopy"))["path"],"--redefine-sym","f0="+symbol,str(original),str(aliased)]
    result=subprocess.run(command,capture_output=True,timeout=60)
    (directory/"alias.stdout").write_bytes(result.stdout);(directory/"alias.stderr").write_bytes(result.stderr)
    assert result.returncode==0 and not result.stdout and not result.stderr
    after=elf(aliased.read_bytes())
    assert after["sections"][".text"]["data"]==parsed["sections"][".text"]["data"]
    assert after["symbols"][symbol]["value"]==parsed["symbols"]["f0"]["value"]
    assert identity(compiler)==producer
    return dict(source=identity(directory/"source.hepta"),compiler=producer,runs=runs,
        raw_object=identity(original),object=identity(aliased),alias_command=command,export=symbol,
        text_sha256=sha(parsed["sections"][".text"]["data"]),text_bytes=parsed["sections"][".text"]["size"],
        entry_offset=parsed["symbols"]["f0"]["value"],symbol_only_alias=True,instruction_bytes_rewritten=False)


def inventory(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p!=output/"report.json"}


def build(output,directories):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    directories={name:str(Path(path).resolve()) for name,path in directories.items()}
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_subject_calls=0,
        guest_executions=0,runtime_qualified=False,full_linux_acceptance="HOLD")
    try:
        qualifies=qualification(directories);source_rows={str(p.relative_to(ROOT)):identity(p) for p in sources()}
        for name,row in source_rows.items():
            saved=output/"inputs"/name;saved.parent.mkdir(parents=True,exist_ok=True)
            saved.write_bytes((ROOT/name).read_bytes());assert sha(saved.read_bytes())==row["sha256"]
        modules={}
        for role,path,symbol,producer in SPECS:
            modules[role]=compile_object(output,role,raw_source(path),
                Path(directories[producer])/"compiler-rebuilt-2",symbol)
        assert modules["capture"]["text_sha256"]==json.loads(capture.LOCK.read_bytes())["terminal_text_sha256"]
        assert modules["enter"]["text_sha256"]==json.loads(user.LOCK.read_bytes())["terminal_text_sha256"]
        report.update(status="COMPILED",compiler_directories=directories,qualifications=qualifies,
            source_inputs=source_rows,modules=modules,objcopy=identity(shutil.which("objcopy")),
            artifacts=inventory(output),subject_compilations=10,
            tls_graph_admission_claimed_for_raw_transport=False)
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:(output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    return report


def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="COMPILED"
    output=Path(report["output"])
    assert qualification(report["compiler_directories"])==report["qualifications"]
    assert set(report["source_inputs"])=={str(p.relative_to(ROOT)) for p in sources()}
    for name,row in report["source_inputs"].items():
        assert identity(ROOT/name)==row
        assert (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
    assert set(report["modules"])=={row[0] for row in SPECS}
    for role,path,symbol,producer in SPECS:
        row=report["modules"][role]
        assert identity(row["source"]["path"])==row["source"] and Path(row["source"]["path"]).read_bytes()==raw_source(path)
        assert identity(row["compiler"]["path"])==row["compiler"]
        assert Path(row["compiler"]["path"])==Path(report["compiler_directories"][producer])/"compiler-rebuilt-2"
        for key in ("raw_object","object"):assert identity(row[key]["path"])==row[key]
        raw=Path(row["raw_object"]["path"]).read_bytes();original=elf(raw)
        final=elf(Path(row["object"]["path"]).read_bytes())
        assert original["sections"][".text"]["data"]==final["sections"][".text"]["data"]
        assert row["text_sha256"]==sha(original["sections"][".text"]["data"])
        assert row["text_bytes"]==original["sections"][".text"]["size"]
        assert row["entry_offset"]==original["symbols"]["f0"]["value"]==final["symbols"][symbol]["value"]
        assert row["export"]==symbol and len(row["runs"])==2
        for run in row["runs"]:
            assert run["command"]==[row["compiler"]["path"]] and run["environment"]=={"PATH":""}
            assert run["returncode"]==0
            for key in ("stdout","stderr"):assert identity(run[key]["path"])==run[key]
            assert Path(run["stdout"]["path"]).read_bytes()==raw and not Path(run["stderr"]["path"]).read_bytes()
        assert row["alias_command"]==[report["objcopy"]["path"],"--redefine-sym","f0="+symbol,
                                       row["raw_object"]["path"],row["object"]["path"]]
        assert row["symbol_only_alias"] is True and row["instruction_bytes_rewritten"] is False
    assert report["modules"]["capture"]["text_sha256"]==json.loads(capture.LOCK.read_bytes())["terminal_text_sha256"]
    assert report["modules"]["enter"]["text_sha256"]==json.loads(user.LOCK.read_bytes())["terminal_text_sha256"]
    assert inventory(output)==report["artifacts"] and identity(report["objcopy"]["path"])==report["objcopy"]
    assert report["subject_compilations"]==10 and report["host_subject_calls"]==report["guest_executions"]==0
    assert report["tls_graph_admission_claimed_for_raw_transport"] is report["runtime_qualified"] is False
    assert report["full_linux_acceptance"]=="HOLD"
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",type=Path);p.add_argument("--verify",type=Path)
    for name in ("capture","kernel","frame"):p.add_argument("--"+name+"-compiler-dir",type=Path)
    a=p.parse_args()
    if a.verify:r=verify(json.loads(a.verify.read_bytes()))
    else:
        directories={name:getattr(a,name+"_compiler_dir") for name in ("capture","kernel","frame")}
        assert a.output and all(directories.values());r=build(a.output,directories)
    print(json.dumps(dict(status=r["status"],modules={name:row["object"] for name,row in r["modules"].items()},
        host_subject_calls=0,guest_executions=0),sort_keys=True))


if __name__=="__main__":main()
