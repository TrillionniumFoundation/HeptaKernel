#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recount the retained 83-target workflow without transferring execution credit."""
import ast
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
PREVIOUS='validation/runtime102-frontier-20261226/snapshot-v2.json'
OUTPUT='validation/runtime102-frontier-20261227-a51f/snapshot-v3.json'
ORIGINAL_MAKE='validation/runtime102-frontier-20261227-a51f/original-runtime101-disk-init-runtime.mk'


def read(name):return json.loads((ROOT/name).read_bytes())


def identity(name):
    raw=(ROOT/name).read_bytes()
    return dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def snapshot():
    prior=read(PREVIOUS);result=copy.deepcopy(prior)
    workflow=prior['workflow']['path'];makefile=prior['makefile']['path']
    names=ast.literal_eval(re.findall(r'requested_runtime_targets=(\[[^\n]+\])',(ROOT/workflow).read_text())[0])
    assert names==prior['current_workflow_targets'] and len(names)==len(set(names))==83
    assert identity(workflow)==prior['workflow']
    old=(ROOT/ORIGINAL_MAKE).read_bytes();old_id=identity(ORIGINAL_MAKE)
    assert (old_id['bytes'],old_id['sha256'])==(prior['makefile']['bytes'],prior['makefile']['sha256'])
    before=b'\t$(disk_init_runtime_consumer) tests/vfs_path_stat_support.py \\\n'
    after=b'\t$(PYTHON) -B tests/vfs_path_stat_support.py \\\n'
    assert old.count(before)==1 and old.replace(before,after,1)==(ROOT/makefile).read_bytes()
    result['makefile']=identity(makefile)
    result['makefile_change']=dict(original=old_id,current=identity(makefile),
        target='test-disk-init-owned-stat-metadata',before=before.decode(),after=after.decode(),
        complete_one_span_inverse_checked=True,previously_completed_target_recipes_changed=False)
    rows={row['target']:row for row in result['targets']};groups={}
    for row in rows.values():
        row['candidate_bound']=row['status']!='NO_COMPLETED_CANDIDATE_EVIDENCE_IN_THIS_SNAPSHOT'

    def add(group,path,targets,status,kind,candidate=True,**scope):
        report=read(path);assert report['status']=='PASS' and targets and len(targets)==len(set(targets))
        receipt=identity(path)
        groups[group]=dict(execution_evidence=receipt,targets=targets,evidence_kind=kind,candidate_bound=candidate,scope=scope)
        for target in targets:
            assert rows[target]['status']=='NO_COMPLETED_CANDIDATE_EVIDENCE_IN_THIS_SNAPSHOT',target
            rows[target]=dict(target=target,campaign=group,status=status,evidence_kind=kind,
                candidate_bound=candidate,execution_evidence=receipt,scope=scope)

    add('descriptors','validation/native-descriptors-runtime102-20261226/receipt.json',
        ['test-native-disk-init-descriptors'],'FRESH_NATIVE_CONSUMER_PASS','FRESH_NATIVE',
        actual_native_calls=5497,guest_executions=0,original_mains_executed=True)
    add('owned-stat-metadata','validation/runtime102-owned-stat-metadata-20261226/execution-evidence.json',
        ['test-disk-init-owned-stat-metadata'],'FRESH_NATIVE_CONSUMER_PASS','FRESH_NATIVE_WITH_SEPARATE_REFERENCE',
        actual_native_calls=85294,host_only_original_path_reference_calls=18645,
        host_authored_normalization=True,guest_executions=0,original_mains_executed=True)
    add('loader-alias-reference','validation/loader-alias-retire-reference-20261226/execution.json',
        ['test-disk-init-loader-alias-retire-reference'],'INDEPENDENT_REFERENCE_WORKFLOW_PASS','PURE_REFERENCE_MODEL',
        candidate=False,model_calls=3284,shape_refusals=6,native_executions=0,guest_executions=0)
    path='validation/runtime102-entry-stack-20261227/report.json';report=read(path)
    add('entry-stack',path,[row['target'] for row in report['cohorts'].values()],
        'STATIC_BINDING_AND_CONTROL_PASS','DERIVED_STATIC_CONTROLS',
        original_static_cases=89,additional_capture_provenance_cases=8,refusals=97,
        native_executions=0,guest_executions=0,original_mains_executed=False)
    path='validation/runtime102-startup8-20261227/report.json';report=read(path)
    add('startup8',path,report['selected_targets'],'STATIC_BINDING_AND_CONTROL_PASS','DERIVED_STATIC_CONTROLS',
        refusals=370,native_executions=0,guest_executions=0,original_mains_executed=False)
    path='validation/runtime102-arena-20261227/report.json';report=read(path)
    add('arena-entry',path,[report['original_target']],'STANDALONE_CANDIDATE_OWNER_GUEST_PASS','STANDALONE_GUEST_FIXTURE',
        fixture_boots=4,candidate_image_boots=0,candidate_owner_native_calls=98,
        separate_legacy_control_native_calls=98,reader_refusals=508)
    path='validation/runtime102-layout-stack-20261227/report.json';report=read(path)
    add('layout-stack',path,report['selected_targets'],'FRESH_NATIVE_CONSUMER_PASS','FRESH_NATIVE',
        actual_native_calls=91,actual_hia_compiler_executions=12,ordinary_linker_executions=6,
        complete_payload_cases_replayed=85,complete_payload_bytes_replayed=463865,
        compiled_control_output_hashes_replayed=6,guest_executions=0,original_mains_executed=True)
    path='validation/runtime102-resource-layout-20261227/report.json';report=read(path)
    add('resource-layout',path,[report['selected_target']],'STATIC_BINDING_AND_CONTROL_PASS','DERIVED_STATIC_CONTROLS',
        literal_refusals=15,receipt_refusals=6,native_executions=0,guest_executions=0,original_mains_executed=False)
    add('native-pmm','validation/runtime102-native-pmm-20261227/report.json',
        ['test-native-disk-init-pmm','test-native-disk-init-user-memory-claim'],
        'FRESH_NATIVE_CONSUMER_PASS','FRESH_NATIVE',actual_native_calls=889,
        pmm_coordinator_calls=222,pmm_lifetime_calls=218,claim_pool_calls=82,
        claim_calls=281,claim_lifetime_calls=86,actual_hia_compiler_executions=0,
        ordinary_linker_executions=0,guest_executions=0,original_mains_executed=True,
        saved_canary_bytes=0,lifetime_request_postimages_saved=False,
        pmm_lifetime_boot_work_postimages_saved=False)
    result.update(schema='heptakernel.runtime102-frontier-snapshot.v3',snapshot_date='2026-12-27',
        previous_snapshot=identity(PREVIOUS),targets=[rows[n] for n in names],additional_evidence_groups=groups,
        snapshot_builder=identity(str(Path(__file__).relative_to(ROOT))))
    complete=[row for row in result['targets'] if row['status']!='NO_COMPLETED_CANDIDATE_EVIDENCE_IN_THIS_SNAPSHOT']
    candidate=[row for row in complete if row['candidate_bound']]
    remaining=[row['target'] for row in result['targets'] if row not in complete]
    assert (len(complete),len(candidate),len(remaining))==(65,64,18)
    result['remaining_targets']=remaining
    result['totals'].update(targets_with_completed_workflow_evidence=len(complete),
        targets_with_completed_candidate_evidence=len(candidate),independent_reference_targets=1,
        remaining_targets_in_this_snapshot=len(remaining),fresh_native_targets=14,
        static_targets=15,standalone_candidate_owner_fixture_targets=1,
        standalone_candidate_owner_fixture_boots=4)
    assert 26+14+8+15+1+1==len(complete)
    coverage=read('compatibility/coverage.json')
    families=[row for group in coverage['source_family_obligations'].values() for row in group]
    counts=dict(system_gates=dict(Counter(row['status'] for row in coverage['gates'])),
        x86_syscall_rows=dict(Counter(row['status'] for row in coverage['x86_64_syscall_table'])),
        source_families=dict(Counter(row['status'] for row in families)))
    assert counts==prior['global_inventory']['counts'] and (len(coverage['gates']),len(coverage['x86_64_syscall_table']),len(families))==(17,422,659)
    result['global_inventory']=dict(source=identity('compatibility/coverage.json'),baseline=coverage['baseline'],counts=counts,
        inventory_complete=coverage['inventory_complete'],full_rewrite_complete=coverage['full_rewrite_complete'])
    result['evidence_scope']='Exact existing 83-target workflow: candidate-bound and independent reference evidence counted separately. Fixed arena fixtures are separate from runtime102 image boots. New103/104 guests and v8 owner fixtures transfer no credit to this graph. Constructing this snapshot adds no executions.'
    assert result['full_linux_acceptance']=='HOLD' and result['runtime_qualified'] is False
    return result


if __name__=='__main__':
    result=snapshot();path=ROOT/OUTPUT;path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(result['totals'],sort_keys=True))
