#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check production-stage process cleanup and saved invocation provenance."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
import tempfile
from pathlib import Path
import subprocess
import sys
import time
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import ensure_hia_production_boot_v1 as entry

SCHEMA = "heptakernel.production-kernel-entry-controls.v1"
CHILD = """import json,os,signal,sys,time
from pathlib import Path
signal.signal(signal.SIGTERM,signal.SIG_IGN)
raw=Path('/proc/self/stat').read_text()
start=raw[raw.rfind(')')+2:].split()[19]
Path(sys.argv[1]).write_text(json.dumps(dict(pid=os.getpid(),starttime=start)))
time.sleep(30)
"""
FIXTURE = """import json,os,subprocess,sys,tempfile,time
from pathlib import Path
mode,marker=sys.argv[1],Path(sys.argv[2])
assert os.environ['TMPDIR']==str(marker.parent/'temporary')
with tempfile.TemporaryDirectory() as temporary:
    assert Path(temporary).parent==marker.parent/'temporary'
if mode=='failure':
    print('partial standard output',flush=True)
    print('partial error output',file=sys.stderr,flush=True)
    raise SystemExit(7)
child=subprocess.Popen([sys.executable,'-I','-S','-B','-c',sys.argv[3],str(marker)])
deadline=time.monotonic()+5
while not marker.exists():
    assert time.monotonic()<deadline
    time.sleep(0.01)
print('child recorded',flush=True)
if mode=='orphan':
    os._exit(0)
assert mode=='timeout'
time.sleep(30)
"""

def inspect_child(row):
    stat = Path("/proc") / str(row["pid"]) / "stat"
    try:
        raw = stat.read_text()
    except (FileNotFoundError, ProcessLookupError):
        return dict(original_process_running=False, observed_state="gone")
    fields = raw[raw.rfind(")") + 2:].split()
    if fields[19] != row["starttime"]:
        return dict(original_process_running=False, observed_state="pid-reused")
    return dict(original_process_running=fields[0] not in ("Z", "X"), observed_state=fields[0])

def process_controls(output):
    fixture = output / "fixture.py"
    fixture.write_text(FIXTURE)
    cases = []
    for mode in ("orphan", "timeout", "failure"):
        directory = output / mode
        directory.mkdir()
        marker = directory / "child.json"
        report = dict(schema=SCHEMA + ".stage", commands=[])
        error = None
        try:
            entry.command(directory, report, mode, str(fixture),
                [mode, str(marker), CHILD], 1.0 if mode == "timeout" else 10)
        except (subprocess.TimeoutExpired, AssertionError) as failure:
            error = type(failure).__name__
        saved = json.loads((directory / "report.json").read_bytes())
        assert saved == report and len(report["commands"]) == 1
        receipt = report["commands"][0]
        assert receipt["start_new_session"] and receipt["process_group_stopped"]
        assert receipt["cleanup_error"] is None
        assert receipt["environment"] == {"TMPDIR": str(directory / "temporary")}
        assert receipt["argv"] == [str(entry.PYTHON), "-I", "-S", "-B",
            str(fixture), mode, str(marker), CHILD]
        assert receipt["timeout_seconds"] == (1.0 if mode == "timeout" else 10)
        for stream in ("stdout", "stderr"):
            entry.read_identity(receipt[stream])
        if mode == "orphan":
            assert error is None and receipt["exit"] == 0 and not receipt["timed_out"]
        elif mode == "timeout":
            assert error == "TimeoutExpired" and receipt["timed_out"]
            assert receipt["exit"] != 0 and receipt["error"]
        else:
            assert error == "AssertionError" and receipt["exit"] == 7
            assert Path(receipt["stdout"]["path"]).read_text() == "partial standard output\n"
            assert Path(receipt["stderr"]["path"]).read_text() == "partial error output\n"
        observed = None
        if mode != "failure":
            child = json.loads(marker.read_bytes())
            deadline = time.monotonic() + 2
            while True:
                observed = inspect_child(child)
                if not observed["original_process_running"]:
                    break
                assert time.monotonic() < deadline, ("owned descendant survived", mode, child)
                time.sleep(0.01)
            observed["child"] = child
        cases.append(dict(case=mode,status="PASS",exception=error,receipt=receipt,child_readback=observed))
    return cases

def provenance_controls(path):
    path = Path(path).resolve()
    before = entry.IDENTITY(path)
    report = json.loads(path.read_bytes())
    assert report["schema"] == entry.SCHEMA and report["status"] == "BUILT" and report["mode"] == "fresh"
    output = Path(report["output"]).resolve()
    entry.check_commands(output, report)
    results, mutations = [], []
    for index, row in enumerate(report["commands"]):
        for kind in ("script", "argument", "timeout"):
            mutations.append((row["stage"] + "-" + kind, index, kind))
    mutations += [("wrong-working-directory",0,"cwd"),("missing-group-cleanup",0,"cleanup"),
                  ("swapped-output-streams",0,"streams"),
                  ("wrong-temporary-directory",0,"temporary"),("extra-environment-receipt",0,"extra-environment")]
    for label, index, kind in mutations:
        wrong = copy.deepcopy(report)
        row = wrong["commands"][index]
        if kind == "script":
            row["argv"][4] += ".wrong"
        elif kind == "argument":
            row["argv"][-1] += ".wrong"
        elif kind == "timeout":
            row["timeout_seconds"] += 1
        elif kind == "cwd":
            row["cwd"] += ".wrong"
        elif kind == "cleanup":
            row["process_group_stopped"] = False
        elif kind == "temporary":
            row["environment"]["TMPDIR"] += ".wrong"
        elif kind == "extra-environment":
            row["environment"]["UNDECLARED_TEST_VARIABLE"] = "1"
        else:
            row["stdout"], row["stderr"] = row["stderr"], row["stdout"]
        try:
            entry.check_commands(output, wrong)
        except AssertionError as failure:
            results.append(dict(case=label,status="REFUSED",reason=str(failure)))
        else:
            raise AssertionError(("incorrect stage receipt accepted", label))
    assert entry.IDENTITY(path) == before
    return dict(pipeline_report=before,incorrect_receipts_rejected=len(results),cases=results,
        original_pipeline_report_unchanged=True,new_build_stage_executions=0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--pipeline-report",type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.is_relative_to(ROOT)
    output.mkdir(parents=True,exist_ok=False)
    source = [entry.IDENTITY(p) for p in (Path(__file__).resolve(),
        Path(entry.__file__).resolve(), Path(entry.build_processes.__file__).resolve())]
    previous_environment, previous_cached = os.environ.get("TMPDIR"), tempfile.tempdir
    with entry.temporary_workspace(output, create=True) as temporary:
        assert os.environ["TMPDIR"] == str(temporary)
        with tempfile.TemporaryDirectory() as nested:
            assert Path(nested).parent == temporary
    assert os.environ.get("TMPDIR") == previous_environment and tempfile.tempdir == previous_cached
    cases = process_controls(output)
    provenance = provenance_controls(args.pipeline_report) if args.pipeline_report else None
    assert source == [entry.IDENTITY(row["path"]) for row in source]
    result = dict(schema=SCHEMA,status="PASS",source_inputs=source,process_cases=cases,
        complete_stage_receipts_retained=True,owned_fixture_descendants_stopped=2,
        task_temporary_directory_used=True,parent_temporary_settings_restored=True,
        fixture_stage_processes=3,invocation_provenance=provenance,
        hia_compiler_invocations=0,native_kernel_calls=0,guest_executions=0)
    entry.write_json(output/"report.json",result)
    print(json.dumps(dict(status="PASS",process_cases=len(cases),
        owned_fixture_descendants_stopped=2,
        incorrect_receipts_rejected=None if provenance is None else provenance["incorrect_receipts_rejected"]),
        sort_keys=True))

if __name__ == "__main__":
    main()
