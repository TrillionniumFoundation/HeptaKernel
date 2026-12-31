#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the complete reversible derivation of the restored runtime105 consumer."""
from __future__ import annotations
import argparse, ast, hashlib, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Restored consumer derivation requires assertions")
ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "tools/run_disk_init_user_entry_runtime_v1.py"
TARGET = ROOT / "tools/run_disk_init_user_entry_restored_runtime_v1.py"
ORIGINAL_SHA256 = "f5e843b13b6dd2c1e0a0b85bf1982eeea79b030f5d17b725b877f03000c83db3"
SCHEMA = "heptakernel.runtime105-restored-consumer-source.v1"
GLOBALS = (
    ('"""Run retained workloads against an explicitly verified 105-object runtime.',
     '"""Run restored runtime105 workloads with an explicit execution clock domain.'),
    ('import disk_init_user_entry_runtime_provider_v1 as provider\n',
     'import disk_init_user_entry_runtime_provider_v1 as provider\nimport disk_init_user_entry_restored_clock_v1 as restored_clock\n'),
    ('SCHEMA="heptakernel.disk-init-user-entry-runtime-qualification.v1"',
     'SCHEMA="heptakernel.disk-init-user-entry-restored-runtime-qualification.v1"'),
)
EDITS = {
    "runner_derivation": (
        ('import author_disk_init_user_entry_runner_v1 as author',
         'import author_disk_init_user_entry_restored_runner_v1 as author'),
    ),
    "replay_case": (
        ('    verify_machine(entry,result,view)',
         '    assert entry["execution_clock_domain"]==view["restored_clock_binding"]["execution_clock_domain"]\n    verify_machine(entry,result,view)'),
    ),
    "run": (
        ('    source=source_binding();original_functions=functions()\n    view=provider.verify(args.build_report)\n    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)\n    report=initial_receipt(output,view,source)',
         '    source=source_binding();original_functions=functions()\n    assert args.suite=="all" and not args.smoke,"restored consumer requires the complete 24-case matrix"\n    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)\n    clock_admission_path=output/"clock-admission.json"\n    original_view,clock_admission=restored_clock.admit(args.build_report,args.restoration_receipt,clock_admission_path)\n    view=restored_clock.execution_view(original_view,clock_admission,identity(clock_admission_path))\n    report=initial_receipt(output,view,source)\n    report.update(restored_clock.receipt_fields(clock_admission_path,clock_admission))'),
        ('        frozen=time.monotonic_ns();assert frozen>view["image_frozen_monotonic_ns"]',
         '        restored_clock.require_current_domain(clock_admission)\n        frozen=time.monotonic_ns();assert frozen>view["image_frozen_monotonic_ns"]'),
        ('            for case in selected:\n                location=parent/case["name"]',
         '            for case in selected:\n                restored_clock.require_current_domain(clock_admission)\n                location=parent/case["name"]'),
        ('                assert result["status"]=="PASS"\n                entry=dict',
         '                assert result["status"]=="PASS"\n                restored_clock.require_current_domain(clock_admission)\n                entry=dict'),
        ('                    qemu=report["tools"]["qemu"],',
         '                    qemu=report["tools"]["qemu"],execution_clock_domain=clock_admission["execution_clock_domain"],'),
        ('        assert provider.verify(args.build_report)==view',
         '        assert provider.verify(args.build_report)==original_view\n        assert restored_clock.verify_admission(clock_admission_path,original_view,args.restoration_receipt,current_domain=True)==clock_admission\n        assert restored_clock.execution_view(original_view,clock_admission,identity(clock_admission_path))==view'),
    ),
    "load_execution": (
        ('    assert report["new_provider_preflight_and_final_readback"]',
         '    assert report["new_provider_preflight_and_final_readback"]\n    assert report["restored_clock_admission"]==view["restored_clock_binding"]["admission_receipt"]\n    assert report["restoration_receipt"]==view["restored_clock_binding"]["restoration_receipt"]\n    assert report["execution_clock_domain"]==view["restored_clock_binding"]["execution_clock_domain"]\n    assert report["original_image_frozen_monotonic_ns"]==view["restored_clock_binding"]["original_image_frozen_monotonic_ns"]'),
    ),
    "aggregate": (
        ('    view=provider.verify(args.build_report)',
         '    original_view=provider.verify(args.build_report)\n    assert args.execution and len(args.execution)==1,"one complete restored execution is required"\n    execution_header=json_loads(Path(args.execution[0]).read_bytes())\n    clock_admission_path=Path(execution_header["restored_clock_admission"]["path"])\n    assert identity(clock_admission_path)==execution_header["restored_clock_admission"]\n    clock_admission=restored_clock.verify_admission(clock_admission_path,original_view,args.restoration_receipt,current_domain=False)\n    view=restored_clock.execution_view(original_view,clock_admission,identity(clock_admission_path))'),
        ('    report=initial_receipt(output,view,source,aggregate=True)',
         '    report=initial_receipt(output,view,source,aggregate=True)\n    report.update(restored_clock.receipt_fields(clock_admission_path,clock_admission))'),
        ('        assert provider.verify(args.build_report)==view and functions()==original_functions',
         '        assert provider.verify(args.build_report)==original_view and functions()==original_functions\n        assert restored_clock.verify_admission(clock_admission_path,original_view,args.restoration_receipt,current_domain=False)==clock_admission\n        assert restored_clock.execution_view(original_view,clock_admission,identity(clock_admission_path))==view'),
    ),
    "main": (
        ('    parser.add_argument("--build-report",type=Path)',
         '    parser.add_argument("--build-report",type=Path)\n    parser.add_argument("--restoration-receipt",type=Path)'),
        ('assert not any((args.build_report,args.qemu,args.qemu_binary,args.output,args.aggregate,args.execution,args.smoke))',
         'assert not any((args.build_report,args.restoration_receipt,args.qemu,args.qemu_binary,args.output,args.aggregate,args.execution,args.smoke))'),
        ('    assert args.build_report and args.output',
         '    assert args.build_report and args.output and args.restoration_receipt'),
        ('    args.build_report=args.build_report.resolve();args.output=args.output.resolve()',
         '    args.build_report=args.build_report.resolve();args.output=args.output.resolve()\n    args.restoration_receipt=args.restoration_receipt.resolve()'),
    ),
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def function(source,name):
    matches=[node for node in ast.parse(source).body if isinstance(node,ast.FunctionDef) and node.name==name]
    assert len(matches)==1
    return ast.get_source_segment(source,matches[0])
def replace(source,old,new):
    assert source.count(old)==1,("exact unique derivation input",old[:100])
    return source.replace(old,new,1)
def derive(raw,*,inverse=False):
    source=raw.decode()
    if not inverse:
        assert sha(raw)==ORIGINAL_SHA256
        for old,new in GLOBALS:source=replace(source,old,new)
    names=list(EDITS)
    if inverse:names.reverse()
    for name in names:
        before=function(source,name);after=before
        for old,new in (reversed(EDITS[name]) if inverse else EDITS[name]):
            after=replace(after,new,old) if inverse else replace(after,old,new)
        source=replace(source,before,after)
    if inverse:
        for old,new in reversed(GLOBALS):source=replace(source,new,old)
        assert sha(source.encode())==ORIGINAL_SHA256
    ast.parse(source);return source.encode()
def check():
    sys.path.insert(0,str(ROOT/"tools"))
    import author_disk_init_user_entry_runner_v1 as previous
    prior=previous.check()
    original,actual=ORIGINAL.read_bytes(),TARGET.read_bytes()
    assert derive(original)==actual and derive(actual,inverse=True)==original
    untouched={node.name for node in ast.parse(original).body if isinstance(node,ast.FunctionDef)}-set(EDITS)
    for name in untouched:assert function(original.decode(),name)==function(actual.decode(),name)
    return dict(schema=SCHEMA,status="CONSUMER_DERIVATION_PASS",complete_retained_source_inverse=True,
        original_runner=dict(path=str(ORIGINAL),bytes=len(original),sha256=sha(original)),
        restored_runner=dict(path=str(TARGET),bytes=len(actual),sha256=sha(actual)),
        author_sha256=sha(Path(__file__).read_bytes()),retained_original_derivation=prior,
        explicit_edit_groups=len(GLOBALS)+sum(map(len,EDITS.values())),unchanged_complete_functions=sorted(untouched),
        original_machine_validator_unchanged=True,original_case_functions_unchanged=True,original_source_pins_unchanged=True,
        original_reports_rewritten=False,original_images_rewritten=False,execution_clock_admission_required=True,
        foreign_monotonic_values_compared=False,new_hia_compiler_invocations=0,new_native_subject_calls=0,
        new_guest_executions=0,runtime_qualified=False,full_linux_acceptance="HOLD")
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--write",action="store_true");args=parser.parse_args()
    if args.write:
        assert not TARGET.exists();TARGET.write_bytes(derive(ORIGINAL.read_bytes()))
    print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
