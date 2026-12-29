#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run only the three original ordinary memory/frame qualification entry points."""
from pathlib import Path
import argparse, hashlib, json, os, subprocess, sys, time
assert __debug__ and not sys.flags.optimize
ROOT=Path(__file__).resolve().parents[2]
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kind",choices=("memory-admit","memory-start","frame-bridge"),required=True)
    for name in ("runtime-report","profiles","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();output=a.output.resolve();output.mkdir(parents=True,exist_ok=False)
    runtime_id=identity(a.runtime_report);runtime=json.loads(a.runtime_report.read_bytes())
    assert runtime["status"]=="BUILT" and runtime["native_linked_object_count"]==101
    common=["--core-compiler",str(a.profiles/"core/native-compiler-rebuilt-2"),
            "--views-compiler-dir",str(a.profiles/"views"),
            "--disjoint-compiler-dir",str(a.profiles/"disjoint")]
    if a.kind=="memory-admit":
        provider=runtime["native"]["memory_report"]
        assert identity(provider["path"])==provider
        steps=[("build","tests/disk_init_memory_admit_build_support.py",
                ["--provider-report",provider["path"],*common,"--output",str(output/"native")]),
               ("host","tests/test_disk_init_memory_admit.py",
                ["--native-report",str(output/"native/report.json"),"--output",str(output/"host")])]
    elif a.kind=="memory-start":
        steps=[("build","tests/disk_init_memory_start_build_support.py",
                ["--runtime-report",str(a.runtime_report.resolve()),*common,"--output",str(output/"native")]),
               ("host","tests/test_disk_init_memory_start.py",
                ["--native-report",str(output/"native/report.json"),"--output",str(output/"host")])]
    else:
        steps=[("host","tests/test_vfs_frame_bridge.py",
                ["--runtime-report",str(a.runtime_report.resolve()),"--output",str(output/"host")])]
    sources={script:identity(ROOT/script) for _,script,_ in steps}
    for script,row in sources.items():
        target=output/"driver-inputs"/script;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes((ROOT/script).read_bytes());assert identity(target)["sha256"]==row["sha256"]
    report=dict(schema="heptakernel.native-memory-frame-original-driver.v1",status="RUNNING",
        kind=a.kind,runtime_report=runtime_id,source_inputs=sources,driver=identity(__file__),
        interpreter=identity(sys.executable),steps=[],guest_executions=0,privileged_executions=0,
        old_tests_or_gates_changed=False,full_linux_acceptance="HOLD")
    save(output/"orchestration.json",report)
    try:
        for label,script,arguments in steps:
            argv=[sys.executable,"-I","-S","-B",str(ROOT/script),*arguments]
            started=time.monotonic()
            result=subprocess.run(argv,cwd=ROOT,capture_output=True,timeout=1200)
            stdout,stderr=output/(label+".stdout"),output/(label+".stderr")
            stdout.write_bytes(result.stdout);stderr.write_bytes(result.stderr)
            report["steps"].append(dict(label=label,argv=argv,returncode=result.returncode,
                elapsed_seconds=time.monotonic()-started,stdout=identity(stdout),stderr=identity(stderr)))
            save(output/"orchestration.json",report)
            assert result.returncode==0,(label,result.stderr.decode(errors="replace"))
        assert identity(a.runtime_report)==runtime_id
        for script,row in sources.items():assert identity(ROOT/script)==row
        host=json.loads((output/"host/report.json").read_bytes());assert host["status"]=="PASS"
        report.update(status="PASS",host_report=identity(output/"host/report.json"),
                      original_sources_and_runtime_reread=True)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:save(output/"orchestration.json",report)
    print(json.dumps(dict(status=report["status"],kind=a.kind,output=str(output)),sort_keys=True))
if __name__=="__main__":main()
