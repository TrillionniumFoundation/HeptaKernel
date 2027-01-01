#!/usr/bin/env python3
"""Execute distinct full-u64 control graphs; no production schema substitution."""
from __future__ import annotations
import argparse
import json
import sys
import time
from pathlib import Path

if not __debug__:
    raise SystemExit("Control qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_getrusage_nochild_controls_v1 as controls
import run_disk_init_getrusage_nochild_runtime_v1 as campaign
SCHEMA="heptakernel.disk-init-getrusage-nochild-full-u64-guest-controls.v1"
PAIRS={("handler",1<<32),("handler",(1<<32)+16),("selector",(1<<32)+1)}
identity,load,save,normalized=campaign.identity,campaign.load,campaign.save,campaign.normalized


def validate_view(view):
    assert (view["schema"],view["provider"],view["status"])==(
        "heptakernel.disk-init-getrusage-nochild-runtime-control.v1",
        "getrusage-nochild-runtime108-control","CONTROL_BUILT")
    assert view["native_linked_object_count"]==108
    c=view["control"]
    assert (c["role"],c["status"]) in PAIRS
    assert c["selected_syscall_ordinal"]==5 and c["retained_completed_user_returns"]==4
    assert identity(view["executable"]["image"]["path"])==view["executable"]["image"]
    return c


def schedule(views):
    assert len(views)==3
    assert {(validate_view(v)["role"],v["control"]["status"]) for v in views.values()}==PAIRS
    rows=[]
    for label,view in sorted(views.items(),key=lambda x:(x[1]["control"]["role"],x[1]["control"]["status"])):
        c=view["control"];q35=c["status"]==(1<<32)+16
        rows.append((label,dict(name=c["role"]+"-"+str(c["status"]),kind="full-u64-negative",
            board="q35" if q35 else "pc",ram_mib=96 if q35 else 64,
            block_size=4096 if q35 else 1024,variant="b" if q35 else "a",
            fatal_status=c["status"],fatal_role=c["role"])))
    return rows


def semantic_replay(report):
    rows=[]
    for entry in report["results"]:
        assert identity(entry["view"]["path"])==entry["view"]
        assert identity(entry["report"]["path"])==entry["report"]
        view=load(entry["view"]["path"]);c=validate_view(view);result=load(entry["report"]["path"])
        assert result["status"]=="PASS" and result["controlled_nonproduction_image"] is True
        assert result["supplied_view_schema"]==view["schema"] and result["supplied_provider"]==view["provider"]
        assert result["case"]==entry["case"]
        assert result["fatal_status"]==c["status"] and result["fatal_role"]==c["role"]
        assert result["frozen_monotonic_ns"]==entry["current_control_freeze_monotonic_ns"]
        campaign.verify_machine(entry["case"],result,view,report["tools"]["qemu"])
        actual=normalized(campaign.oracle.observe(view,result["fixture"],result["machine"],
            fatal_status=c["status"],fatal_role=c["role"]))
        assert actual==result["observations"]==load(Path(result["output"])/"observations.json")
        assert (actual["actual_syscalls"],actual["completed_returns"],actual["actual_creation_refusals"])==(5,4,4)
        assert actual["protection_fault"] is None
        assert result["machine"]["stopped_reason"]=="runtime-fail-stop"
        rows.append(dict(case=entry["case"],observation=actual))
    assert {(row["case"]["fatal_role"],row["case"]["fatal_status"]) for row in rows}==PAIRS
    return rows


def totals(rows):
    return dict(actual_guest_executions=len(rows),
        actual_syscalls=sum(r["observation"]["actual_syscalls"] for r in rows),
        completed_returns=sum(r["observation"]["completed_returns"] for r in rows),
        full_width_failure_stops=len(rows),creation_refusals=4*len(rows),
        selector_controls=sum(r["case"]["fatal_role"]=="selector" for r in rows),
        handler_controls=sum(r["case"]["fatal_role"]=="handler" for r in rows))


def run(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),
        control_manifest=identity(args.control_manifest),results=[],
        production_runtime_qualified=False,full_linux_acceptance="HOLD",
        new_hia_compiler_invocations=0,old_guest_credit_transferred=False,
        control_images_accepted_by_production_provider=False)
    save(output/"report.json",report)
    try:
        views=controls.verify_controls(args.control_manifest);plan=schedule(views)
        assert identity(args.control_manifest)==report["control_manifest"]
        save(output/"control-manifest.json",load(args.control_manifest))
        report["saved_control_manifest"]=identity(output/"control-manifest.json")
        report["sources"]=campaign.snapshot_sources(output)
        tools={n:identity(campaign.executable(n)) for n in ("as","ld","objdump")}
        tools.update(python=identity(Path(sys.executable).resolve()),qemu=identity(args.qemu),
                     qemu_binary=identity(args.qemu_binary))
        for n in ("mke2fs","debugfs","e2fsck"):
            tools[n]=identity(campaign.support.fixtures.executable(n))
        assert tools["qemu_binary"]["sha256"]==campaign.QEMU_SHA256
        commands=[]
        assert "10.0.13" in campaign.command(output,"qemu-version",[args.qemu,"--version"],commands).decode()
        report.update(tools=tools,commands=commands,strictly_verified_control_graphs=3,
                      production_parent_strictly_verified=True)
        (output/"views").mkdir()
        for label,case in plan:
            view=views[label];validate_view(view)
            path=output/"views"/(case["name"]+".json");save(path,view)
            # Fresh local monotonic sample after strict control verification.
            frozen=time.monotonic_ns()
            result=campaign.run_case(output/case["name"],case,args.qemu,view,frozen)
            report["results"].append(dict(case=case,input_label=label,view=identity(path),
                report=identity(Path(result["output"])/"report.json"),
                current_control_freeze_monotonic_ns=frozen))
            save(output/"report.json",report)
        campaign.check_sources(report["sources"])
        assert identity(args.control_manifest)==report["control_manifest"]
        for row in tools.values():assert identity(row["path"])==row
        campaign.deny_execution()
        rows=semantic_replay(report);counts=totals(rows)
        assert counts==dict(actual_guest_executions=3,actual_syscalls=15,completed_returns=12,
            full_width_failure_stops=3,creation_refusals=12,selector_controls=1,handler_controls=2)
        save(output/"semantic-replay.json",dict(status="PASS",results=rows,counts=counts,
            new_guest_executions=0,new_native_subject_calls=0,new_compiler_invocations=0,
            all_subprocess_creation_forbidden=True))
        report.update(status="PASS",counts=counts,semantic_replay=identity(output/"semantic-replay.json"),
            full_u64_fail_closed_qualified=True,process_exit_not_confused_with_high_status=True,
            fifth_syscall_never_returned_to_user=True)
        report["artifacts"]=campaign.snapshots(output);save(output/"report.json",report)
        return report
    except BaseException as error:
        report["error"]=repr(error);save(output/"report.json",report);raise


def replay(path):
    report=load(path)
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    assert Path(report["output"])/"report.json"==Path(path).resolve()
    campaign.check_sources(report["sources"])
    campaign.check_artifacts(Path(report["output"]),report["artifacts"])
    assert identity(report["control_manifest"]["path"])==report["control_manifest"]
    assert identity(report["saved_control_manifest"]["path"])==report["saved_control_manifest"]
    assert load(report["control_manifest"]["path"])==load(report["saved_control_manifest"]["path"])
    for row in report["tools"].values():assert identity(row["path"])==row
    campaign.deny_execution();rows=semantic_replay(report)
    assert totals(rows)==report["counts"]
    return dict(schema=SCHEMA+".saved-replay",status="PASS",counts=report["counts"],
        new_guest_executions=0,new_compiler_invocations=0,new_native_subject_calls=0,
        all_subprocess_creation_forbidden=True,strict_native_graph_rebuilt=False,
        production_runtime_qualified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--control-manifest",type=Path);p.add_argument("--qemu",type=Path)
    p.add_argument("--qemu-binary",type=Path);p.add_argument("--output",type=Path)
    p.add_argument("--replay",type=Path);a=p.parse_args()
    if a.replay:
        assert not any((a.control_manifest,a.qemu,a.qemu_binary,a.output));result=replay(a.replay.resolve())
    else:
        assert all((a.control_manifest,a.qemu,a.qemu_binary,a.output))
        for n in ("control_manifest","qemu","qemu_binary"):setattr(a,n,getattr(a,n).resolve())
        result=run(a)
    print(json.dumps({k:result[k] for k in ("schema","status","counts")},sort_keys=True))


if __name__=="__main__":
    main()
