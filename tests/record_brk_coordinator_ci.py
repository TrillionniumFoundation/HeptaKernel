#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the saved eight-object brk component campaigns to their exact Git source."""
from __future__ import annotations
import argparse,json,os,re,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("brk component receipts require Python assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_brk_coordinator_build_support as native
import test_disk_init_brk_coordinator as host
import test_guest_brk_coordinator_qemu as guest
identity=native.identity
SCHEMA="heptakernel.brk-coordinator-ci.v1"
INTEGRATION=("Makefile","tools/brk_coordinator.mk","tests/record_brk_coordinator_ci.py",
             ".github/workflows/native-hia-brk-coordinator.yml")

def strict_source():
    expected=os.environ["GITHUB_SHA"]
    assert re.fullmatch("[0-9a-f]{40}",expected)
    actual=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
    assert actual==expected
    status=subprocess.run(["git","status","--porcelain","--untracked-files=all"],
        cwd=ROOT,check=True,capture_output=True)
    assert status.stdout==status.stderr==b""
    tree=subprocess.check_output(["git","rev-parse","HEAD^{tree}"],cwd=ROOT,text=True).strip()
    assert re.fullmatch("[0-9a-f]{40}",tree)
    return dict(commit=actual,tree=tree)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("native-report","host-report","guest-report","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    source=strict_source();target=args.output.resolve()
    assert target.is_relative_to(ROOT/"build") and not target.exists()
    paths={name:getattr(args,name+"_report").resolve() for name in ("native","host","guest")}
    assert len(set(paths.values()))==3
    report_ids={name:identity(path) for name,path in paths.items()}
    integration={name:identity(ROOT/name) for name in INTEGRATION}
    ordinary=host.verify_saved(paths["host"])
    physical=guest.verify_saved(paths["guest"])
    assert ordinary["native_report"]==physical["native_report"]==report_ids["native"]
    assert ordinary["subject_native_entry_calls"]==ordinary["completed_native_calls"]==ordinary["case_count"]==191
    assert ordinary["continuous_byte_histories"]==6
    assert ordinary["privileged_host_calls"]==ordinary["physical_commits"]==ordinary["guest_executions"]==0
    assert physical["counts"]==dict(guest_boots=4,real_ring3_syscalls=94,real_page_faults=8,
        physical_transactions=28,zeroed_pages=20,released_pages=16)
    assert physical["scope"]["physical_component_qualified"] is True
    assert physical["scope"]["original_provider_objects_unchanged"] is True
    assert physical["scope"]["default_syscall_12_route"] is False
    assert physical["scope"]["full_linux_acceptance"]=="HOLD"
    built=json.loads(paths["native"].read_bytes())
    assert built["schema"]==native.SCHEMA and built["status"]=="COMPILED"
    assert built["native_object_count"]==8 and built["ordinary_selected_object_count"]==5
    assert built["caller_abi_records"]==10 and built["caller_external_relocations"]==9
    assert Path(built["binding"]["source"]["path"]).resolve()==ROOT/"src/disk_init_brk_coordinator.hepta"
    assert built["full_runtime_stack_proved"] is built["runtime_qualified"] is False
    assert {name:identity(path) for name,path in paths.items()}==report_ids
    assert {name:identity(ROOT/name) for name in INTEGRATION}==integration
    assert strict_source()==source
    result=dict(schema=SCHEMA,status="PASS",source_commit=source["commit"],source_tree=source["tree"],
        strict_clean_git_tree=True,reports=report_ids,integration_sources=integration,
        native_source=built["binding"]["source"],native_objects=8,caller_abi_records=10,
        caller_external_call_sites=9,component_stack=built["stack"],
        retained_host_calls=191,retained_host_histories=6,retained_physical_guest_counts=physical["counts"],
        complete_original_saved_readers_passed=True,new_native_calls=0,new_guest_executions=0,
        new_privileged_calls=0,physical_component_qualified=True,
        default_syscall_12_route=False,full_default_runtime_stack_proved=False,
        all_anonymous_consumers_v2=False,usercopy_v2=False,linux_brk_reference_executions=0,
        full_hia_rewrite_complete=False,full_linux_acceptance="HOLD")
    target.parent.mkdir(parents=True,exist_ok=True)
    created=False
    try:
        with target.open("x") as stream:
            created=True;json.dump(result,stream,indent=2,sort_keys=True);stream.write("\n")
        assert json.loads(target.read_bytes())==result
        assert strict_source()==source
    except BaseException:
        if created:target.unlink(missing_ok=True)
        raise
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
