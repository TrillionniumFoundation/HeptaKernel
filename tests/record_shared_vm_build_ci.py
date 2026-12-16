#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind compiled shared-VM sources and objects without calling subject entries."""
from __future__ import annotations
import argparse, json, os, re, subprocess, sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('shared-VM CI receipts require Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_shared_vm_coordinator_build_support as support

WORKFLOW='.github/workflows/native-hia-shared-vm-build.yml'
RECORDER='tests/record_shared_vm_build_ci.py'


def unique_members(pairs):
    value={}
    for name,item in pairs:
        assert name not in value,('duplicate JSON member',name)
        value[name]=item
    return value


def decode(raw):
    return json.loads(raw,object_pairs_hook=unique_members)


def strict_source():
    expected=os.environ['GITHUB_SHA']
    assert re.fullmatch(r'[0-9a-f]{40}',expected)
    actual=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    assert actual==expected
    status=subprocess.run(['git','status','--porcelain','--untracked-files=all'],
        cwd=ROOT,check=True,capture_output=True)
    assert status.stdout==status.stderr==b''
    return actual


def verify_build(path):
    path=Path(path).resolve();bound=support.identity(path)
    result=decode(path.read_bytes())
    assert result['output']==str(path.parent)
    assert result['schema']==support.SCHEMA and result['status']=='COMPILED'
    support.verify(result)
    for name in ('every_source_and_tool_reread','ordinary_native_prelink_pass','complete_vm_object_bound'):
        assert result[name] is True
    expected={str(p.relative_to(ROOT)) for p in support.source_paths()}
    assert set(result['source_inputs'])==expected
    for name,row in result['source_inputs'].items():
        assert support.identity(ROOT/name)==row
        assert (path.parent/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    count=total=0
    for name,row in result['artifacts'].items():
        assert support.identity(path.parent/name)==row
        count+=1;total+=row['bytes']
    for name in ('subject_native_calls','native_caller_calls_during_build','privileged_executions','guest_executions'):
        assert type(result[name]) is int and result[name]==0
    for name in ('runtime_qualified','runtime_route_installed','real_privileged_objects_compiled',
                 'real_privileged_objects_loaded','full_runtime_stack_proved',
                 'unified_mixed_profile_native_gate','physical_zeroing_qualified','physical_publication_qualified'):
        assert result[name] is False
    assert (result['provider_native_object_count'],result['ordinary_native_object_count'],
        result['ordinary_import_export_count'],result['vm_caller_objects'],result['vm_caller_records'])==(9,7,8,1,13)
    assert result['full_linux_acceptance']=='HOLD'
    assert support.identity(path)==bound
    return result,bound,dict(source_inputs=len(expected),saved_artifacts=count,
        saved_artifact_bytes=total,complete_inventory_reread=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path,default=ROOT/'build/shared-vm-native/report.json')
    parser.add_argument('--output',type=Path,default=ROOT/'build/shared-vm-build-ci/report.json')
    args=parser.parse_args()
    head=strict_source();target=args.output.resolve()
    assert not target.exists()
    built,bound,inventory=verify_build(args.build_report)
    coordinator=built['coordinator']
    assert coordinator['empty_PATH_identical_compiles']==2
    assert coordinator['actual_privileged_executions']==0
    assert coordinator['text_bytes']>0
    integration={name:support.identity(ROOT/name) for name in (WORKFLOW,RECORDER)}
    for name,row in integration.items():assert support.identity(ROOT/name)==row
    assert strict_source()==head
    receipt=dict(schema='heptakernel.shared-vm-build-ci.v1',status='PASS',
        source_commit=head,strict_clean_git_tree=True,build_report=bound,
        source_binding=built['binding'],source_and_artifact_inventory=inventory,
        integration_sources=integration,compiler=built['compiler'],
        compiler_qualification=built['compiler_qualification'],
        ordinary_object_count=7,ordinary_provider_exports=8,
        provider_reports_original_object_count=9,
        vm_caller_objects=1,vm_caller_records=13,
        native_caller_object_sha256=coordinator['object_sha256'],
        native_caller_text_bytes=coordinator['text_bytes'],
        source_import_signatures=built['import_signatures'],
        source_export_signatures=built['export_signatures'],
        ordinary_native_prelink_pass=True,complete_vm_object_bound=True,
        native_compile_qualified=True,ordinary_host_transactions_qualified=False,
        subject_native_calls=0,native_calls_added_by_recorder=0,
        original_library_loaded_by_recorder=False,
        real_privileged_objects_compiled=False,real_privileged_objects_loaded=False,
        privileged_executions=0,guest_executions=0,
        physical_zeroing_qualified=False,physical_publication_qualified=False,
        runtime_route_installed=False,runtime_qualified=False,syscall_12_qualified=False,
        unified_mixed_profile_native_gate=False,full_runtime_stack_proved=False,
        full_hia_rewrite_complete=False,full_linux_acceptance='HOLD')
    target.parent.mkdir(parents=True,exist_ok=True)
    try:
        support.write_json(target,receipt)
        assert decode(target.read_bytes())==receipt
        assert strict_source()==head
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    print(json.dumps(receipt,sort_keys=True))


if __name__=='__main__':main()
