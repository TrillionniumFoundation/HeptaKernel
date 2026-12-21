#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reread the genuine TLS seed archive and reject changed binding evidence."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("TLS seed controls require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"tests")]
import prepare_x86_tls_snapshot_compiler as subject

def run(checkout, output):
    checkout, output = Path(checkout).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    fixture = output/"source"
    paths = set(subject.source_paths()) | {Path(__file__).resolve()}
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.suffix == ".py" and path.is_relative_to(ROOT):
                paths.add(path)
    identities = {str(p.relative_to(ROOT)):subject.identity(p) for p in sorted(paths)}
    for path in sorted(paths):
        saved = fixture/path.relative_to(ROOT)
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(path.read_bytes())
    python = Path(sys.executable).resolve()
    python_id = subject.identity(python)
    seed = output/"seed"
    def preparation(path):
        return [str(python),"-I","-S","-B",
            str(fixture/"tools/prepare_x86_tls_snapshot_compiler.py"),
            "--release-checkout",str(checkout),"--output",str(path)]
    code = ("import sys;sys.path[:0]="
        + repr([str(fixture/"tools"),str(fixture/"tests")])
        + ";import prepare_x86_tls_snapshot_compiler as p;p.verify_prepared("
        + repr(str(seed/"report.json"))+")")
    verification = [str(python),"-I","-S","-B","-c",code]
    commands, rejected = [], []
    def execute(name, argv, reason=None):
        result = subprocess.run(argv,capture_output=True,timeout=90)
        (output/(name+".stdout")).write_bytes(result.stdout)
        (output/(name+".stderr")).write_bytes(result.stderr)
        commands.append(dict(name=name,argv=argv,exit_code=result.returncode,
            stdout=subject.identity(output/(name+".stdout")),
            stderr=subject.identity(output/(name+".stderr"))))
        if reason is None:
            assert result.returncode == 0, result.stderr.decode(errors="replace")
        else:
            error = result.stderr.decode(errors="replace")
            assert result.returncode != 0 and "AssertionError" in error and reason in error, error
            rejected.append(dict(name=name,reason_fragment=reason))
    report = dict(schema="heptakernel.tls-seed-binding-controls.v1",status="FAIL",
        source_inputs=identities,python=python_id,compiler_invocations=0,
        native_subject_calls=0,guest_executions=0,runtime_qualified=False,full_linux_acceptance="HOLD")
    try:
        execute("prepare",preparation(seed))
        execute("saved-readback",verification)
        prepared = json.loads((seed/"report.json").read_bytes())
        assert (prepared["archive_members_reread"],prepared["original_files_reread"],
            prepared["original_bytes_reread"],prepared["historical_source_inputs_reread"]) == (665,664,13806655,66)
        for role,name,prepare_reason,verify_reason in (
            ("canonical","tools/check_disk_init_boot_stack.py","LEGACY_CHECKER_SHA256","LEGACY_CHECKER_SHA256"),
            ("typed","tools/check_hia_kernel_buffer_stack.py","assert raw == members","assert source.read_bytes() == observed")):
            path = fixture/name
            raw = path.read_bytes()
            try:
                path.write_bytes(raw+b"\n# deliberate identity refusal\n")
                execute(role+"-prepare",preparation(output/(role+"-refused")),prepare_reason)
                execute(role+"-saved",verification,verify_reason)
            finally:
                path.write_bytes(raw)
        for name,path in (("compiler",seed/"compiler-3"),
            ("archive",seed/"archive-inputs"/subject.ARCHIVE_NAME)):
            raw = path.read_bytes()
            try:
                path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                execute(name+"-saved",verification,"checked_bytes")
            finally:
                path.write_bytes(raw)
        path = seed/"report.json"
        raw = path.read_bytes()
        for name,key,value,reason in (
            ("legacy-record","legacy_boot_stack_checker",{},"legacy_boot_stack_checker"),
            ("source-role","current_to_archived_source_inputs",{},"current_to_archived_source_inputs"),
            ("invented-guest","guest_executions",1,'assert report[name] == 0'),
            ("invented-runtime","runtime_qualified",True,'runtime_qualified')):
            changed = json.loads(raw);changed[key]=value
            try:
                path.write_text(json.dumps(changed)+"\n")
                execute(name,verification,reason)
            finally:
                path.write_bytes(raw)
        extra = seed/"extra"
        try:
            extra.write_bytes(b"unexpected\n")
            execute("extra-output",verification,"== wanted")
        finally:
            extra.unlink()
        execute("final-readback",verification)
        assert len(rejected) == 11
        assert all(subject.identity(ROOT/name)==row for name,row in identities.items())
        assert subject.identity(python)==python_id
        report.update(status="PASS",positive_controls=3,negative_controls=len(rejected),
            rejected_controls=rejected,commands=commands,source_inputs_unchanged=True,
            prepared_report=subject.identity(seed/"report.json"),
            archive_members_reread=665,original_files_reread=664,original_bytes_reread=13806655,
            historical_source_inputs_reread=66)
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:
        (output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    return report

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-checkout",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    report=run(args.release_checkout,args.output)
    print(json.dumps({name:report[name] for name in ("status","positive_controls","negative_controls",
        "compiler_invocations","native_subject_calls","guest_executions")},sort_keys=True))
