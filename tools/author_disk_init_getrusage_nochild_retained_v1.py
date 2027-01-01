#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain every runtime105 guest case and refusal oracle on the new image."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Retained source checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_user_entry_runner_v1 as previous
import author_disk_init_uname_runtime107_v1 as transforms
OLD_RUNNER=ROOT/"tools/run_disk_init_user_entry_runtime_v1.py"
OLD_OBSERVER=ROOT/"tests/disk_init_user_entry_runtime_observer_v1.py"
RUNNER=ROOT/"tools/run_disk_init_getrusage_nochild_retained_v1.py"
OBSERVER=ROOT/"tests/disk_init_getrusage_nochild_retained_observer_v1.py"
PINS={str(OLD_RUNNER.relative_to(ROOT)):"f5e843b13b6dd2c1e0a0b85bf1982eeea79b030f5d17b725b877f03000c83db3",
      str(OLD_OBSERVER.relative_to(ROOT)):"25cbab3ff7533a558917f051b6d19dbd50c932933c9bd7aeee8392ace287ae16"}
sha=lambda raw:hashlib.sha256(raw).hexdigest()
HELPERS='''def retained_execution_view(args, *, live):
    view, baseline = provider.execution_views(args.build_report,args.execution_clock,live=live)
    assert view["native_linked_object_count"]==108 and baseline["native_linked_object_count"]==105
    return view

def workspace_untouched(result,view):
    symbols=view["physical_binding"]["symbols"]
    dump=result["machine"]["dumps"]["kernel-memory"]
    raw=Path(dump["file"]["path"]).read_bytes()
    assert identity(dump["file"]["path"])==dump["file"]
    assert dump["address"]==symbols["__kernel_start"] and len(raw)==dump["bytes"]
    offset=symbols["getrusage_nochild_pages"]-dump["address"]
    assert 0<=offset and offset+8192<=len(raw)
    assert raw[offset:offset+8192]==bytes(8192),"retained workload changed dedicated getrusage workspace"

'''
def originals():
    previous.check()
    for name,digest in PINS.items():
        assert sha((ROOT/name).read_bytes())==digest,name
    return {name:transforms.identity(ROOT/name) for name in PINS}

def render():
    originals()
    old=OLD_OBSERVER.read_bytes()
    text=old.decode()
    edits=[
      ("heptakernel.disk-init-user-entry-runtime-provider.v1","heptakernel.disk-init-getrusage-nochild-runtime-provider.v1",2),
      ("heptakernel.disk-init-user-entry-runtime-observer.v1","heptakernel.disk-init-getrusage-nochild-retained-observer.v1",1),
      ('view["native_linked_object_count"]==105','view["native_linked_object_count"]==108',
       text.count('view["native_linked_object_count"]==105')),
      ("104 -> 105","104 -> 108",1)]
    observer=transforms.transform(old,edits)
    raw=OLD_RUNNER.read_bytes()
    changes=[
      ("Run retained workloads against an explicitly verified 105-object runtime.",
       "Run retained workloads against an explicitly verified 108-object runtime.",1),
      ("import disk_init_user_entry_runtime_provider_v1 as provider",
       "import disk_init_getrusage_nochild_runtime_provider_v1 as provider",1),
      ("import disk_init_user_entry_runtime_observer_v1 as early",
       "import disk_init_getrusage_nochild_retained_observer_v1 as early",1),
      ('SCHEMA="heptakernel.disk-init-user-entry-runtime-qualification.v1"',
       'SCHEMA="heptakernel.disk-init-getrusage-nochild-retained-qualification.v1"',1),
      ("import author_disk_init_user_entry_runner_v1 as author",
       "import author_disk_init_getrusage_nochild_retained_v1 as author",1),
      ('["native_linked_object_count"]==105','["native_linked_object_count"]==108',3),
      ('native_linked_object_count=105,','native_linked_object_count=108,',1),
      ("complete 24-case user-entry migration matrix","complete 24-case getrusage retained matrix",2),
      ("provider.verify(args.build_report)","retained_execution_view(args,live=not args.aggregate)",4),
      ('view["image_frozen_monotonic_ns"]',"provider.execution_freeze(view)",2),
      ('    parser.add_argument("--build-report",type=Path)\n',
       '    parser.add_argument("--build-report",type=Path)\n    parser.add_argument("--execution-clock",type=Path)\n',1),
      ("assert not any((args.build_report,args.qemu,args.qemu_binary,args.output,args.aggregate,args.execution,args.smoke))",
       "assert not any((args.build_report,args.qemu,args.qemu_binary,args.output,args.aggregate,args.execution,args.smoke,args.execution_clock))",1),
      ("    assert args.build_report and args.output\n","    assert args.build_report and args.output and args.execution_clock\n",1),
      ("    args.build_report=args.build_report.resolve();args.output=args.output.resolve()\n",
       "    args.build_report=args.build_report.resolve();args.output=args.output.resolve();args.execution_clock=args.execution_clock.resolve()\n",1),
      ("    verify_machine(entry,result,view)\n","    verify_machine(entry,result,view)\n    workspace_untouched(result,view)\n",1),
      ('                assert result["status"]=="PASS"\n',
       '                assert result["status"]=="PASS"\n                workspace_untouched(result,view)\n',1),
      ("def main():",HELPERS+"def main():",1)]
    runner=transforms.transform(raw,changes)
    return {RUNNER:runner,OBSERVER:observer}

def check():
    pinned=originals()
    generated=render()
    for path,raw in generated.items():
        assert path.read_bytes()==raw,path
    return dict(schema="heptakernel.disk-init-getrusage-nochild-retained-source.v1",status="SOURCE_DERIVATION_PASS",
        original_sources=pinned,generated={str(p.relative_to(ROOT)):transforms.identity(p) for p in generated},
        original_native_object_count=105,current_native_object_count=108,retained_case_count=24,
        complete_runner_and_observer_inverses=True,original_case_matrix_retained=True,
        original_refusal_conditions_retained=True,extra_workspace_zero_assertions=True,
        explicit_local_execution_clock=True,original_functions_replaced=False,original_module_globals_modified=False,
        guest_executions=0,full_linux_acceptance="HOLD")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    if args.write:
        for path,raw in render().items():
            with path.open("xb") as stream:stream.write(raw)
    print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
