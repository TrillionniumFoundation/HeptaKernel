#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise full-tree and cached imports without compiling or executing HIA."""
from pathlib import Path
import argparse,hashlib,json,shutil,subprocess,sys


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def write(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")


PROBE=r'''
import importlib.util,json,sys
from pathlib import Path
tree,support,qemu,mode=map(str,sys.argv[1:])
tree=Path(tree);support=Path(support)
sys.path[:0]=[str(tree/"tools"),str(tree/"tests")]
def exact(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
if mode.endswith("cached"):
    prior=exact("test_x86_owner_current_frame_qemu",tree/"tests/test_x86_owner_current_frame_qemu.py")
    prior.load(tree)
driver=exact("frozen_lifecycle",tree/"tests/test_x86_owner_lifecycle_qemu.py")
if mode.startswith("original"):
    driver.load(tree,support)
else:
    entry=exact("future_lifecycle_entry",tree/"tools/run_x86_owner_lifecycle.py")
    entry.configure(driver,tree,support,source_root=tree)
qualification=json.loads(Path(qemu).read_bytes())
selected={name:str(Path(getattr(driver,name).__file__).resolve()) for name in
          ("cases","owner","original","qmp","trace_support","runtime","evidence")}
print(json.dumps(dict(mode=mode,selected=selected,
    runtime_qualification_source_matches=driver.identity(driver.runtime.__file__)==qualification["source"],
    source_inputs=driver.source_inputs(tree),new_guest_executions=0,new_native_executions=0),sort_keys=True))
'''


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository",type=Path,required=True)
    parser.add_argument("--support-root",type=Path,required=True)
    parser.add_argument("--lifecycle-patch",type=Path,required=True)
    parser.add_argument("--entry-patch",type=Path,required=True)
    parser.add_argument("--qemu-report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve()
    if output.exists():raise ValueError("Use a fresh import-check output directory")
    output.mkdir(parents=True);tree=output/"full-tree";tree.mkdir()
    copied={}
    for name in ("tools","tests","compatibility"):
        source=args.repository.resolve()/name
        shutil.copytree(source,tree/name,ignore=shutil.ignore_patterns("__pycache__"))
        copied[name]=sum(p.is_file() for p in (tree/name).rglob("*"))
    for base in (args.lifecycle_patch.resolve(),args.entry_patch.resolve()):
        for path in sorted(base.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and "validation" not in path.relative_to(base).parts:
                target=tree/path.relative_to(base);target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,target)
    probe=output/"probe.py";probe.write_text(PROBE)
    rows=[]
    for mode in ("original-fresh","original-cached","explicit-fresh","explicit-cached"):
        command=[sys.executable,str(probe),str(tree),str(args.support_root.resolve()),str(args.qemu_report.resolve()),mode]
        process=subprocess.run(command,capture_output=True,timeout=30)
        stdout,stderr=output/(mode+".stdout"),output/(mode+".stderr")
        stdout.write_bytes(process.stdout);stderr.write_bytes(process.stderr)
        if process.returncode or process.stderr:raise ValueError("Import probe failed: "+mode+": "+process.stderr.decode())
        result=json.loads(process.stdout)
        expected={
            "cases":tree/"tools/x86_owner_lifecycle_cases.py",
            "owner":tree/"tools/build_x86_owner_current_frame_v1.py",
            "original":args.support_root.resolve()/"tests/test_x86_owner_current_frame_qemu.py",
            "qmp":tree/"tools/runtime103_qmp_binding.py",
            "trace_support":args.support_root.resolve()/"tools/x86_owner_current_frame_guest_evidence.py",
            "runtime":args.support_root.resolve()/"tools/owner_qemu_runtime.py",
            "evidence":tree/"tools/x86_owner_lifecycle_evidence.py"}
        if mode.startswith("explicit"):
            if result["selected"]!={k:str(v) for k,v in expected.items()} or not result["runtime_qualification_source_matches"]:
                raise ValueError("Explicit role-selected modules differ")
        if mode=="original-cached" and result["runtime_qualification_source_matches"]:
            raise ValueError("Original cached-module mismatch was not reproduced")
        rows.append(dict(mode=mode,command=command,returncode=process.returncode,stdout=identity(stdout),
            stderr=identity(stderr),result=result))
    report=dict(schema="heptakernel.owner-lifecycle-import-selection.v1",status="PASS",
        source=identity(__file__),entry=identity(args.entry_patch.resolve()/"tools/run_x86_owner_lifecycle.py"),
        frozen_driver=identity(args.lifecycle_patch.resolve()/"tests/test_x86_owner_lifecycle_qemu.py"),
        copied_full_destination_inventories=copied,selected_tree=str(tree),probes=rows,
        cached_wrong_path_failure_reproduced=True,explicit_fresh_and_cached_roles_verified=True,
        original_r3_source_and_reports_changed=False,new_guest_executions=0,new_native_executions=0)
    write(output/"report.json",report)
    print(json.dumps(dict(status="PASS",report=identity(output/"report.json"),
        probes=[dict(mode=r["mode"],runtime_source_matches=r["result"]["runtime_qualification_source_matches"])
                for r in rows],new_guest_executions=0),sort_keys=True))


if __name__=="__main__":main()

