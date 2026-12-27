#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the immutable v3 frontier with three fully retained boot targets."""
import copy
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Frontier reconstruction requires assertions')
ROOT = Path(__file__).resolve().parents[1]
PREVIOUS = 'validation/runtime102-frontier-20261227-a51f/snapshot-v3.json'
OUTPUT = 'validation/runtime102-frontier-20261227-a51f/snapshot-v4.json'


def read(path): return json.loads((ROOT/path).read_bytes())


def identity(path):
    raw = (ROOT/path).read_bytes()
    return dict(path=path, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def snapshot():
    previous = read(PREVIOUS); result = copy.deepcopy(previous)
    assert previous['schema'] == 'heptakernel.runtime102-frontier-snapshot.v3'
    assert previous['totals']['targets_with_completed_workflow_evidence'] == 65
    assert all(identity(previous[key]['path']) == previous[key] for key in ('workflow','makefile'))
    assert identity(previous['global_inventory']['source']['path']) == previous['global_inventory']['source']
    rows = {row['target']:row for row in result['targets']}
    for kind, targets in (
        ('user-boot', ['test-native-disk-init-user-paging','test-native-disk-init-user-context']),
        ('boot-memory', ['test-native-disk-boot-memory'])):
        base = 'validation/runtime102-'+kind+'-20261227/'
        report_path = base+'remote-compact.json'; report = read(report_path)
        verified_path = base+'root-archive-verification.json'; verified = read(verified_path)
        assert report['status'] == verified['status'] == 'PASS'
        assert verified['remote_compact'] == identity(report_path)
        assert verified['archive'] == identity(verified['archive']['path'])
        assert verified['every_member_size_mode_sha256_checked'] is True
        assert verified['original_reports_and_fresh_replay_logs_present'] is True
        assert report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD'
        scope = dict(original_mains_executed=True, original_make_executed=False,
            actual_native_calls=report.get('actual_native_calls',report.get('original_main_native_calls')),
            actual_hia_compiler_executions=report['actual_hia_compiler_executions'],
            ordinary_linker_executions=report['ordinary_linker_executions'], guest_executions=0,
            separate_prelink_gate_calls=report.get('ordinary_native_prelink_gate_calls',0),
            complete_raw_archive=verified['archive'], archive_verification=identity(verified_path),
            saved_replay=report['independent_replay']['result'])
        evidence = identity(report_path)
        group = dict(execution_evidence=evidence, targets=targets, evidence_kind='FRESH_NATIVE',
                     candidate_bound=True, scope=scope)
        result['additional_evidence_groups'][kind] = group
        for name in targets:
            assert rows[name]['status'] == 'NO_COMPLETED_CANDIDATE_EVIDENCE_IN_THIS_SNAPSHOT'
            rows[name] = dict(target=name,campaign=kind,status='FRESH_NATIVE_CONSUMER_PASS',
                evidence_kind='FRESH_NATIVE',candidate_bound=True,execution_evidence=evidence,scope=scope)
    result.update(schema='heptakernel.runtime102-frontier-snapshot.v4',previous_snapshot=identity(PREVIOUS),
        snapshot_builder=identity(str(Path(__file__).relative_to(ROOT))),
        targets=[rows[name] for name in previous['current_workflow_targets']])
    complete = [row for row in result['targets'] if row['status'] != 'NO_COMPLETED_CANDIDATE_EVIDENCE_IN_THIS_SNAPSHOT']
    remaining = [row['target'] for row in result['targets'] if row not in complete]
    assert len(complete) == 68 and sum(row['candidate_bound'] for row in complete) == 67 and len(remaining) == 15
    result['remaining_targets'] = remaining
    result['totals'].update(targets_with_completed_workflow_evidence=68,
        targets_with_completed_candidate_evidence=67,remaining_targets_in_this_snapshot=15,fresh_native_targets=17)
    assert 26+17+8+15+1+1 == len(complete)
    assert result['full_linux_acceptance'] == 'HOLD' and result['runtime_qualified'] is False
    return result


if __name__ == '__main__':
    result = snapshot(); (ROOT/OUTPUT).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result['totals'],sort_keys=True))
