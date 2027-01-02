#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay all 19 fresh120 umask guests and complete-byte semantic controls."""
from __future__ import annotations
import argparse
import json
import copy
from pathlib import Path
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fresh shared-VM saved checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
def _load_source_provider():
    """Bootstrap the new provider from .py, without consulting import caches."""
    import hashlib as _hashlib
    import stat as _stat
    import types as _types
    name = "disk_init_prepared_runtime120_heap_provider_v1"
    path = ROOT / "tools" / (name + ".py")
    existing = sys.modules.get(name)
    if existing is not None:
        assert Path(existing.__file__) == path
        existing.SOURCE_IMPORTS.verify_loaded()
        assert name in existing.SOURCE_IMPORTS.loaded
        return existing
    assert path == path.resolve(strict=True)
    before = path.stat()
    assert _stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    row = dict(path=str(path), bytes=len(raw), sha256=_hashlib.sha256(raw).hexdigest(),
               mode=_stat.S_IMODE(before.st_mode))
    after = path.stat()
    assert len(raw) == before.st_size
    assert all(getattr(before, key) == getattr(after, key) for key in
               ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns"))
    module = _types.ModuleType(name)
    module.__file__, module.__package__, module.__cached__ = str(path), "", None
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), module.__dict__)
        assert module.identity(path, mode=True) == row
        module.SOURCE_IMPORTS.record(name, row)
    except BaseException:
        del sys.modules[name]
        raise
    return module

provider = _load_source_provider()
import run_disk_init_prepared_runtime120_umask_guest_v1 as campaign

SCHEMA = "heptakernel.prepared-runtime120-umask-saved.v1"

def control_specs(report):
    symbols=report["view"]["physical_binding"]["symbols"];base=symbols["__kernel_start"]
    def kernel(name,offset=0):return symbols[name]-base+offset
    specs=[]
    def add(name,offset,case="umask/pc-a",dump="kernel-memory"):
        specs.append(dict(name=name,case=case,dump=dump,offset=offset,width=1,mask=1,accepted=False))
    for name,offset in (("fs-magic",119040),("fs-identity",119056),("fs-revision",119072),
                        ("fs-mask-high-word",119084),("adapter-revision",119128),
                        ("adapter-raw-mask",119176),("adapter-reply",119200),("fs-opaque-tail",119096)):
        add(name,kernel("system_context",offset))
    for name,case,offset in (("prefix01-revision","pc-a-prefix-01",119072),
                            ("prefix04-mask","pc-a-prefix-04",119080),
                            ("prefix07-revision","pc-a-prefix-07",119072),
                            ("prefix12-raw-mask","pc-a-prefix-12",119176)):
        add(name,kernel("system_context",offset),"umask/"+case)
    for name,offset in (("prepared-owner-header",0),("prepared-staged-ledger",12288),("prepared-table-tail",32768+511*8)):
        add(name,kernel("anon_context",offset))
    for name,offset in (("retained-private-capture",79312+127),("copy-request-tail",79448+63),
                        ("copy-plan-tail",79512+191),("system-context-tail",122879)):
        add(name,kernel("system_context",offset))
    add("complete-returned-register",624,dump="allocated-user-data0")
    add("canonical-file-state",kernel("state",48))
    add("immutable-kernel-text",kernel("__kernel_start",256))
    by_name={campaign.case_key(row["case"]):row for row in report["results"]}
    assert len(specs)==22 and len({row["name"] for row in specs})==22
    for spec in specs:
        row=by_name[spec["case"]]["machine"]["dumps"][spec["dump"]]
        assert 0<=spec["offset"] and spec["offset"]+spec["width"]<=row["bytes"]
    return specs

def verify_control_artifact(row, spec):
    assert all(row[key] == value for key,value in spec.items() if key != "accepted")
    assert type(row["accepted"]) is bool and row["accepted"] is spec["accepted"]
    assert row["expected_accepted"] is spec["accepted"]
    assert row["original_bytes_unchanged"] is True and row["guest_executions"] == 0
    before_path,after_path = Path(row["original"]["path"]),Path(row["changed"]["path"])
    assert before_path != after_path
    assert campaign.identity(before_path) == row["original"]
    assert campaign.identity(after_path) == row["changed"]
    before,after = before_path.read_bytes(),after_path.read_bytes()
    assert len(before) == len(after) == row["original"]["bytes"] == row["changed"]["bytes"]
    offset,width,mask = spec["offset"],spec["width"],spec["mask"]
    old = int.from_bytes(before[offset:offset+width],"little")
    assert row["old"] == old and row["new"] == old ^ mask
    expected = bytearray(before)
    expected[offset:offset+width] = (old ^ mask).to_bytes(width,"little")
    assert after == expected, "control changed bytes outside its sole declared mutation"
    if spec["accepted"]:
        assert row["error"] is None
    else:
        assert type(row["error"]) is str
    assert campaign.identity(before_path) == row["original"]

def controls(report, output):
    output.mkdir()
    by_name = {campaign.case_key(row["case"]):row for row in report["results"]}
    specs = control_specs(report)
    observations = []
    assert sys.getprofile() is None
    for spec in specs:
        saved = by_name[spec["case"]]
        case = saved["case"]
        target = output/spec["name"]
        target.mkdir()
        evidence = report["case_evidence"][spec["case"]]
        campaign.copy_logs(evidence,target)
        machine = copy.deepcopy(saved["machine"])
        row = machine["dumps"][spec["dump"]]
        original_record = dict(row["file"])
        original = Path(original_record["path"]).read_bytes()
        assert campaign.identity(Path(original_record["path"])) == original_record
        changed = bytearray(original)
        offset,width,mask = spec["offset"],spec["width"],spec["mask"]
        old = int.from_bytes(changed[offset:offset+width],"little")
        changed[offset:offset+width] = (old ^ mask).to_bytes(width,"little")
        path = target/"changed-dump.bin"
        with path.open("xb") as stream:
            stream.write(changed)
        row["file"] = campaign.identity(path)
        function = getattr(campaign.observer,"observe_"+case["suite"])
        function_code = function.__code__
        entries = []
        def entered(frame,event,argument):
            if event == "call" and frame.f_code is function_code:
                assert Path(frame.f_locals["output"]) == target
                entries.append(spec["name"])
        accepted,error = False,None
        sys.setprofile(entered)
        try:
            campaign.observe_case(target,report["view"],saved["fixture"],machine,case,
                None if saved["module"] is None else Path(saved["module"]["path"]))
            accepted = True
        except AssertionError as caught:
            error = str(caught)
        finally:
            sys.setprofile(None)
        assert getattr(campaign.observer,"observe_"+case["suite"]) is function
        assert function.__code__ is function_code and entries == [spec["name"]]
        assert accepted is spec["accepted"], (spec["name"],accepted,spec["accepted"],error)
        assert Path(original_record["path"]).read_bytes() == original
        observed = dict(spec,accepted=accepted,expected_accepted=spec["accepted"],
            old=old,new=old ^ mask,original=original_record,changed=campaign.identity(path),
            error=error,guest_executions=0,original_bytes_unchanged=True,
            complete_observer_entries=entries,observed_machine_metadata_rebound_to_changed_bytes=True)
        verify_control_artifact(observed,spec)
        observations.append(observed)
    assert [row["name"] for row in observations] == [spec["name"] for spec in specs]
    result = dict(status="CONTROLS_PASS",controls=observations,semantic_controls=22,
        rejected_controls=22,accepted_hardware_ad_controls=0,new_guest_executions=0,
        every_control_entered_its_complete_observer_once=True,
        original_functions_and_globals_replaced=False)
    campaign.save(output/"report.json",result)
    return result

def run(args):
    path = Path(args.report).resolve(strict=True)
    original_identity = campaign.identity(path)
    report = campaign.read(path)
    output = campaign.common.safe_output(Path(args.output).absolute(), (
        Path(report["output"]), *campaign.provider.protected_inputs(
            Path(report["build_report"]["path"]),Path(report["saved_admission"]["path"])),
        Path(report["qemu_qualification"]["runtime"])))
    output.mkdir(mode=0o700)
    guard = campaign.common.ExecutionGuard().install()
    result = dict(schema=SCHEMA,status="FAIL",output=str(output),original_report=original_identity,
        new_guest_executions=0,new_hia_compiler_invocations=0,new_native_subject_calls=0,
        new_native_gate_calls=0,prepared_campaign_complete=False,
        fresh_prepared_umask_matrix_qualified=False,full_linux_acceptance="HOLD",
        **{key:False for key in campaign.SCOPE_FALSE})
    campaign.save(output/"report.json",result)
    try:
        result["saved_replay"] = campaign.read_saved(path,output/"observations",guard)
        result["control_observations"] = controls(report,output/"controls")
        campaign.verify_inputs(report)
        assert campaign.provider.build_view(Path(report["build_report"]["path"]),
            Path(report["saved_admission"]["path"]),guard) == report["view"]
        for case in report["results"]:
            assert campaign.case_evidence(case,report) == report["case_evidence"][campaign.case_key(case["case"])]
        assert campaign.identity(path) == original_identity
        result["controller_execution"] = campaign.common.verify_replay_controller(guard,expected_metadata=3)
        result.update(status="SAVED_REPLAY_PASS",replayed_guests=19,positive_guests=19,refusal_guests=0,
            completed_returns=184,umask_calls=104,semantic_controls=22,rejected_controls=22,accepted_hardware_ad_controls=0,
            original_report_unchanged=True,all_original_case_evidence_unchanged=True,
            metadata_python_launch_requests=3,full_admission_data_readbacks=3,
            prepared_campaign_complete=True,fresh_prepared_umask_matrix_qualified=True,
            inverse_checked_complete_umask_observers_used=True)
    except BaseException as error:
        result["error"] = repr(error)
        (output/"failure.txt").write_text(traceback.format_exc())
        raise
    finally:
        result["controller_execution"] = guard.snapshot()
        campaign.save(output/"report.json",result)
    return result

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    result = run(parser.parse_args(argv))
    print(json.dumps({key:result[key] for key in ("schema","status","replayed_guests",
        "completed_returns","rejected_controls","accepted_hardware_ad_controls",
        "metadata_python_launch_requests")},sort_keys=True))

if __name__ == "__main__":
    main()
