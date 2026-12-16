#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind ordinary heap initialization and union ownership to complete traces."""
from __future__ import annotations
import argparse
from collections import Counter
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Heap component receipts require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import disk_init_brk_init_build_support as init_native
import disk_init_brk_plan_build_support as plan_native
import disk_init_combined_ownership_build_support as owner_native
import test_disk_init_brk_init as init_host
import test_disk_init_combined_ownership as owner_host


def reread_inputs(host, output):
    for name, row in host['source_inputs'].items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        assert init_native.identity(ROOT/name) == row
        payload = (output/'inputs'/name).read_bytes()
        assert (len(payload), init_native.sha(payload)) == (row['bytes'], row['sha256'])


def owner_source_inventory():
    """Match the frozen owner campaign's complete compiler/model input set."""
    dependencies = {Path(owner_host.__file__).resolve(),
        Path(owner_host.baseline.__file__).resolve(),
        Path(owner_host.baseline.pmm_reference.__file__).resolve(),
        Path(owner_host.baseline.claim_reference.__file__).resolve(),
        ROOT/'tests/test_pmm_multi_arena.py'}
    return {str(path.relative_to(ROOT)) for path in
            set(owner_native.source_paths()) | dependencies}


def owner_trace(host):
    """Recheck saved full roots through the independent set-union model."""
    counts, phases, statuses = Counter(), Counter(), Counter()
    names = set()
    assert init_native.identity(host['trace']['path']) == host['trace']
    with gzip.open(host['trace']['path'], 'rt', encoding='utf-8') as stream:
        for index, line in enumerate(stream, 1):
            row = json.loads(line)
            assert row['index'] == index and row['name'] not in names
            names.add(row['name'])
            before = [bytes.fromhex(raw) for raw in row['before']]
            after = [bytes.fromhex(raw) for raw in row['after']]
            assert before == after and len(before) == 3
            assert list(map(len, before)) == row['root_bytes']
            expected = owner_host.model(*before)
            assert row['status'] == expected['status']
            assert row['signed_status'] == expected['signed_status']
            assert row['independent_reason'] == expected['reason']
            guards = [(bytes([byte])*64).hex() for byte in (0x91, 0xa7, 0xb3)]
            assert row['canaries_expected'] == row['canaries_observed'] == guards
            assert row['all_complete_readonly_roots_unchanged'] is True
            counts['native_calls'] += 1
            counts['normal_returns'] += 1
            counts['complete_readonly_root_bytes_compared'] += sum(map(len, before))
            counts['canary_bytes_compared'] += 192
            counts['accepted' if row['status'] == 0 else 'refused'] += 1
            if row['status'] == 0:
                assert after[2][:4096] == expected['expected_metadata']
                for key in ('initial_frames', 'mmap_frames', 'heap_frames',
                            'owner_count', 'mmap_owner_count', 'heap_owner_count',
                            'original_pool_pages', 'free_pages'):
                    assert row[key] == expected[key]
                counts['exact_metadata_bytes_compared'] += 4096
                counts['six_initial_frames_retained_checks'] += 1
            phases[row['phase']] += 1
            statuses[str(row['signed_status'])] += 1
    assert dict(counts) == host['counts']
    assert dict(phases) == host['phase_counts']
    assert dict(statuses) == host['native_status_counts']
    return dict(counts=dict(counts), phases=dict(phases), statuses=dict(statuses),
                full_roots_and_canaries_replayed=True, native_calls_added=0,
                old_native_export_calls=0, side_by_side_old_native_comparisons=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--outputs-root', type=Path, default=ROOT/'build')
    parser.add_argument('--local-only', action='store_true',
                        help='Record local source identities without claiming a CI commit.')
    parser.add_argument('--receipt-dir', type=Path,
                        help='Fresh receipt destination for an additional readback without native calls.')
    args = parser.parse_args()
    base = args.outputs_root.resolve()
    paths = {name: base/name/'report.json' for name in
             ('brk-init-native', 'brk-init-plan-native', 'brk-init-host',
              'combined-owner-host', 'combined-owner-stack')}
    reports = {name: json.loads(path.read_bytes()) for name, path in paths.items()}
    identities = {name: init_native.identity(path) for name, path in paths.items()}
    initial = init_native.verify(reports['brk-init-native'])
    plan = plan_native.verify(reports['brk-init-plan-native'])
    host = reports['brk-init-host']
    assert host['schema'] == 'heptakernel.disk-init-brk-init-host.v1' and host['status'] == 'PASS'
    assert host['native_report'] == identities['brk-init-native']
    assert host['plan_native_report'] == identities['brk-init-plan-native']
    assert Path(host['output']).resolve() == paths['brk-init-host'].parent
    replay = init_host.replay(Path(host['output']))
    assert replay == host['replay']
    assert host['attempted_calls'] == host['normal_return_calls'] == replay['normal_return_calls'] == 835
    assert replay['entry_calls'] == {'finish': 240, 'init': 535, 'plan': 60}
    assert replay['native_calls_added'] == replay['physical_backend_calls_added'] == 0
    for row in host['artifacts'].values():
        assert init_native.identity(row['path']) == row
    assert set(host['source_inputs']) == {str(p.relative_to(ROOT)) for p in init_host.source_paths()}
    reread_inputs(host, Path(host['output']))
    assert initial['binding']['retained_plan_source'] == plan['binding']['source']
    for component in (initial, plan):
        assert component['stack']['required_stack_bytes'] <= component['stack']['fixed_stack_bytes'] == 65536
    owned = reports['combined-owner-host']
    assert owned['schema'] == 'heptakernel.disk-init-combined-ownership-qualification.v1'
    assert owned['status'] == 'PASS'
    assert Path(owned['output']).resolve() == paths['combined-owner-host'].parent
    built = owner_native.verify(owned['native_build'])
    assert built['status'] == 'COMPILED'
    assert init_native.identity(owned['native_build_report']['path']) == owned['native_build_report']
    assert json.loads(Path(owned['native_build_report']['path']).read_bytes()) == built
    assert set(owned['source_inputs']) == owner_source_inventory()
    reread_inputs(owned, Path(owned['output']))
    union_replay = owner_trace(owned)
    assert owned['counts']['native_calls'] == owned['counts']['normal_returns'] == 1365
    assert owned['phase_counts'] == {'combined-contract': 183, 'combined-lifetime': 258,
                                     'legacy-contract': 280, 'legacy-lifetime': 644}
    measured = reports['combined-owner-stack']
    assert measured['schema'] == 'heptakernel.disk-init-combined-ownership-stack-measurement.v1'
    assert measured['status'] == 'PASS'
    assert measured['host_qualification_report'] == identities['combined-owner-host']
    assert measured['native_build_report'] == owned['native_build_report']
    assert measured['shared_library'] == built['shared_library']
    for row in measured['source_inputs'].values():
        assert init_native.identity(row['path']) == row
    assert measured['maximum_from_caller_pre_call_bytes'] == measured['maximum_function_stack_bytes'] + 8
    assert measured['required_from_caller_pre_call_bytes'] == 3*measured['maximum_from_caller_pre_call_bytes'] + 4096
    assert measured['required_from_caller_pre_call_bytes'] <= 65536
    assert measured['native_function_executions'] == measured['privileged_host_executions'] == 0
    assert measured['guest_executions'] == 0 and measured['runtime_composition_qualified'] is False
    for report in (host, owned):
        assert report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD'
    for key in ('physical_backend_calls', 'linux_brk_calls', 'privileged_host_executions',
                'guest_executions', 'machine_code_mutations'):
        assert host[key] == 0
    for key in ('physical_pages_allocated', 'physical_pages_freed', 'physical_pages_zeroed',
                'live_page_tables_modified', 'changed_image_executions', 'guest_boots',
                'syscalls_executed', 'privileged_host_calls'):
        assert owned[key] == 0
    assert host['syscall_12_qualified'] is host['physical_commit_qualified'] is False
    assert owned['physical_capacity_increased'] is False
    head, clean = None, False
    if not args.local_only:
        head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        assert head == os.environ['GITHUB_SHA']
        status = subprocess.run(['git', 'status', '--porcelain'], cwd=ROOT,
                                capture_output=True, check=True)
        assert status.stdout == b'' and status.stderr == b''
        clean = True
    receipt = dict(schema='heptakernel.brk-components-qualification.v1', status='PASS',
        source_commit=head, strict_clean_git_tree=clean, local_only=args.local_only,
        reports=identities, initializer_trace_readback=replay, ownership_trace_readback=union_replay,
        complete_ownership_source_inventory_bound=True,
        total_native_calls=835+1365, native_calls_added_by_recorder=0,
        combined_owner_stack=dict(function_bytes=measured['maximum_function_stack_bytes'],
            caller_pre_call_bytes=measured['maximum_from_caller_pre_call_bytes'],
            required_standalone_bytes=measured['required_from_caller_pre_call_bytes']),
        workflow=init_native.identity(ROOT/'.github/workflows/native-hia-brk-components.yml'),
        make_targets=init_native.identity(ROOT/'tools/brk_components.mk'),
        recorder=init_native.identity(Path(__file__)),
        runtime_qualified=False, syscall_12_qualified=False,
        physical_commit_qualified=False, physical_capacity_increased=False,
        full_hia_rewrite_complete=False, full_linux_acceptance='HOLD')
    for name, identity in identities.items():
        assert init_native.identity(paths[name]) == identity
    output = args.receipt_dir.resolve() if args.receipt_dir else base/'brk-components-ci'
    output.mkdir(parents=True, exist_ok=False)
    init_native.write_json(output/'report.json', receipt)
    print('HEPTAKERNEL_BRK_COMPONENTS_RECEIPT_BEGIN')
    print(json.dumps(receipt, sort_keys=True))
    print('HEPTAKERNEL_BRK_COMPONENTS_RECEIPT_END')


if __name__ == '__main__':
    main()
