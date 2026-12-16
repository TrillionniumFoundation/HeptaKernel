#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind an inactive shared transfer's native compilation without invoking its entry."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Shared transfer compilation receipts require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import disk_init_shared_usercopy_transfer_build_support as support

WORKFLOW = '.github/workflows/native-hia-shared-usercopy-transfer.yml'


def unique_members(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, ('duplicate JSON member', key)
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_members)


def strict_source():
    expected = os.environ['GITHUB_SHA']
    assert re.fullmatch(r'[0-9a-f]{40}', expected)
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    assert actual == expected
    status = subprocess.run(['git', 'status', '--porcelain', '--untracked-files=all'],
                            cwd=ROOT, check=True, capture_output=True)
    assert status.stdout == status.stderr == b''
    return actual


def verify_build(path):
    path = Path(path).resolve()
    bound = support.identity(path)
    result = decode(path.read_bytes())
    assert result['output'] == str(path.parent)
    assert result['schema'] == support.SCHEMA and result['status'] == 'COMPILED'
    support.verify(result)
    assert result['complete_source_and_native_text_bound'] is True
    assert result['every_source_and_tool_reread'] is True
    expected = {str(p.relative_to(ROOT)) for p in support.source_paths()}
    assert set(result['source_inputs']) == expected
    count = 0
    total = 0
    for name, row in result['artifacts'].items():
        assert support.identity(path.parent/name) == row
        total += row['bytes']
        count += 1
    for key in ('subject_native_calls', 'privileged_executions', 'guest_executions'):
        assert type(result[key]) is int and result[key] == 0
    for key in ('runtime_qualified', 'physical_transfer_qualified',
                'full_runtime_stack_proved', 'runtime_route_installed',
                'previous_native_object_identity_claimed', 'predecessor_runtime_qualification_reused'):
        assert result[key] is False
    assert result['previous_transfer_object_replaced_if_integrated'] is True
    assert result['native_object_count'] == 1
    measured = result['stack']
    assert measured['standalone_only'] is True
    assert measured['full_runtime_stack_proof_required'] is True
    assert measured['actual_syscall_stack_not_proved_here'] is True
    assert measured['usercopy_coordinator_stack_not_proved_here'] is True
    assert measured['with_one_call_return_bytes'] == measured['export_stack_bytes'] + 8
    policy = support.stack.load_policy()
    assert measured['required_stack_bytes'] == (
        measured['with_one_call_return_bytes'] * policy['minimum_capacity_multiple']
        + policy['additional_reserve_bytes'])
    assert measured['required_stack_bytes'] <= measured['fixed_stack_bytes'] == 65536
    assert result['full_linux_acceptance'] == 'HOLD'
    assert support.identity(path) == bound
    return result, bound, dict(source_inputs=len(expected), saved_artifacts=count,
                               saved_artifact_bytes=total, complete_inventory_reread=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report', type=Path, default=ROOT/'build/shared-usercopy-transfer-native/report.json')
    parser.add_argument('--output', type=Path, default=ROOT/'build/shared-usercopy-transfer-ci/report.json')
    args = parser.parse_args()
    head = strict_source()
    target = args.output.resolve()
    assert not target.exists()
    result, bound, inventory = verify_build(args.build_report)
    integration = {WORKFLOW: support.identity(ROOT/WORKFLOW),
                   'tests/record_shared_usercopy_transfer_ci.py': support.identity(Path(__file__).resolve())}
    for name, row in integration.items():
        assert support.identity(ROOT/name) == row
    assert strict_source() == head
    receipt = dict(schema='heptakernel.shared-usercopy-transfer-build-ci.v2', status='PASS',
        source_commit=head, strict_clean_git_tree=True, build_report=bound,
        source=result['binding']['source_sha256'], abi=result['binding']['abi_sha256'],
        native_object_count=result['native_object_count'],
        native_object_sha256=result['caller']['object_sha256'],
        native_text_bytes=result['native_text_binding']['text_bytes'],
        complete_source_and_native_text_bound=True,
        complete_original_object_text_retained_in_link=True,
        source_and_artifact_inventory=inventory, integration_sources=integration,
        compiler=result['compiler'], compiler_qualification=result['compiler_qualification'],
        standalone_stack=result['stack'], native_compile_qualified=True,
        subject_native_calls=0, subject_native_calls_added_by_recorder=0,
        privileged_executions=0, guest_executions=0,
        runtime_route_installed=False, runtime_qualified=False,
        physical_transfer_qualified=False, privileged_consumer_qualified=False, syscall_12_qualified=False,
        full_runtime_stack_proved=False, previous_native_object_identity_claimed=False,
        previous_transfer_object_replaced_if_integrated=True,
        predecessor_runtime_qualification_reused=False,
        full_hia_rewrite_complete=False, full_linux_acceptance='HOLD')
    target.parent.mkdir(parents=True, exist_ok=True)
    support.write_json(target, receipt)
    assert decode(target.read_bytes()) == receipt
    assert strict_source() == head
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
