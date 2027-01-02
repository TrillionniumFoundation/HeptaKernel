#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay every public-service observation without executing native code."""
from __future__ import annotations

import argparse
import collections
import copy
import gzip
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Shared usercopy service saved checks require assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_shared_usercopy_plan_service_v1_build_support as support
import test_disk_init_shared_usercopy_plan as oracle
import test_disk_init_shared_usercopy_plan_service_v1 as host


def verify_content(report):
    assert report['schema'] == host.SCHEMA and report['status'] == 'PASS'
    assert report['public_export'] == support.EXPORT
    for row in (report['build_report'], report['source'], report['python']):
        assert support.identity(row['path']) == row
    assert report['source'] == support.identity(Path(host.__file__).resolve())
    assert set(report['source_inputs']) == {str(p.relative_to(ROOT)) for p in support.source_paths()}
    for name, row in report['source_inputs'].items():
        assert row == support.identity(ROOT / name)
    built = support.verify(json.loads(Path(report['build_report']['path']).read_bytes()))
    assert report['physical_transfer_calls'] == report['guest_executions'] == 0
    assert report['default_runtime_adopted'] is False and report['full_linux_acceptance'] == 'HOLD'
    assert report['exact_complete_roots_compared'] and report['independent_interval_oracle']
    assert report['retained_allocation_snapshots_authored_by_reference']
    assert report['original_public_planner_native_text_preserved']
    payloads = {}
    for digest, row in report['payloads'].items():
        assert row['sha256'] == digest and support.identity(row['path']) == row
        payloads[digest] = Path(row['path']).read_bytes()

    def read(row):
        assert row == report['payloads'][row['sha256']]
        return payloads[row['sha256']]

    def roots(rows):
        assert len(rows) == 3
        return [read(row) for row in rows]

    expected_text = support.common.object_support.elf(
        Path(built['modules']['correct']['shared_library']['path']).read_bytes())['sections']['.text']['data']
    text_row = dict(bytes=len(expected_text), sha256=support.sha(expected_text),
                    complete_loaded_text_unchanged=True)
    assert report['loaded_native_text'] == text_row
    trace = report['trace']
    assert support.identity(trace['path']) == trace
    counts, returns, names = collections.Counter(), collections.Counter(), set()
    with gzip.open(trace['path'], 'rt', encoding='utf-8') as stream:
        for index, line in enumerate(stream, 1):
            row = json.loads(line)
            assert row['index'] == index and row['name'] not in names
            names.add(row['name'])
            before, after = roots(row['before']), roots(row['after'])
            expected = oracle.model(*before)
            assert row['status'] == expected['status']
            assert row['signed_status'] == expected['signed_status']
            assert after == before[:2] + [expected['output']]
            assert row['expected_output_sha256'] == support.sha(expected['output'])
            assert row['prefix'] == expected.get('prefix')
            assert row['expected_segments'] == json.loads(json.dumps(expected.get('segments')))
            assert row['readonly_inputs_unchanged'] and row['all_canaries_retained']
            assert row['allocated_roots_nonoverlapping'] and row['guard_side_bytes'] == 32
            allocated, spans = row['allocated_spans'], row['payload_spans']
            assert len(allocated) == len(spans) == 3
            for size, (left, right), (start, end) in zip(map(len, before), allocated, spans):
                assert end - start == size and (left, right) == (start - 32, end + 32)
            assert all(b <= c or d <= a for i, (a, b) in enumerate(allocated) for c, d in allocated[i + 1:])
            guards = [bytes([n]) * 64 for n in (0x93, 0xa1, 0xb7)]
            assert [bytes.fromhex(v) for v in row['canaries_before']] == guards
            assert row['canaries_before'] == row['canaries_after'] == row['canaries_expected']
            assert row['precall_canary_bytes_compared'] == row['canary_bytes_compared'] == 192
            assert row['complete_root_bytes_compared'] == sum(map(len, before))
            counts['native_entry_calls'] += 1
            counts['normal_returns'] += 1
            counts[row['phase'] + '_calls'] += 1
            counts['complete_root_bytes_compared'] += sum(map(len, before))
            counts['readonly_input_bytes_compared'] += len(before[0]) + len(before[1])
            counts['canary_bytes_compared'] += 192
            counts['precall_canary_bytes_compared'] += 192
            counts['nonoverlapping_allocated_root_checks'] += 1
            returns[str(expected['signed_status'])] += 1
    assert counts['native_entry_calls'] == 1569
    for name, value in counts.items():
        assert report['counts'][name] == value, (name, value)
    assert report['native_return_counts'] == dict(returns)

    previous = None
    addresses = None
    retained = report['retained_history']
    assert len(retained) == report['counts']['retained_service_calls'] == 11
    for index, row in enumerate(retained, 1):
        assert row['index'] == index and row['all_guards_retained']
        preceding, before, after = roots(row['preceding']), roots(row['before']), roots(row['after'])
        assert list(map(len, before)) == host.ROOT_BYTES
        if previous is not None:
            assert preceding == previous
        changed = list(preceding)
        for key, assignment in row['caller_assignments'].items():
            assert key in ('0', '1')
            changed[int(key)] = read(assignment)
        assert changed == before
        expected = oracle.model(*before)
        assert (row['status'], row['signed_status']) == (expected['status'], expected['signed_status'])
        assert after == before[:2] + [expected['output']]
        assert row['expected_output_sha256'] == support.sha(expected['output'])
        if addresses is None:
            addresses = row['payload_addresses']
        assert row['payload_addresses'] == addresses and len(set(addresses)) == 3
        previous = after
    assert retained[1]['after'][2] == retained[2]['after'][2]
    assert retained[4]['after'][2] != retained[3]['after'][2]
    assert retained[5]['status'] == oracle.U64 - 4 and retained[5]['before'] == retained[5]['after']
    assert retained[7]['status'] == oracle.U64 - 21
    assert report['counts']['retained_complete_root_bytes_compared'] == 11 * sum(host.ROOT_BYTES)

    controls = report['compiled_controls']
    assert [row['variant'] for row in controls] == list(support.CONTROL_EDITS)
    for row in controls:
        before, after = roots(row['before']), roots(row['after'])
        assert before == list(host.control_inputs(row['variant']))
        expected = oracle.model(*before)
        assert row['expected_status'] == expected['status']
        assert row['expected_output_sha256'] == support.sha(expected['output'])
        assert after[:2] == before[:2]
        assert (row['status'], after[2]) != (expected['status'], expected['output'])
        assert row['wrong_native_implementation_detected']
        module = built['modules'][row['variant']]
        assert row['library'] == module['shared_library']
        data = support.common.object_support.elf(Path(row['library']['path']).read_bytes())['sections']['.text']['data']
        assert row['loaded_text'] == dict(bytes=len(data), sha256=support.sha(data), complete_loaded_text_unchanged=True)
    assert report['compiled_wrong_module_calls'] == len(controls) == 3

    cases = list(host.GUARD_CASES)
    for i, required in enumerate(host.ROOT_BYTES):
        cases.extend(f'shape-{i}-{n}' for n in (0, required - 1, required + 1))
    assert [row['case'] for row in report['guarded']] == cases
    for row in report['guarded']:
        assert row['exit_code'] == 0 and support.identity(row['receipt']['path']) == row['receipt']
        guarded = json.loads(Path(row['receipt']['path']).read_bytes())
        assert guarded['case'] == row['case'] and guarded['native_calls'] == 1
        assert guarded['subject_library'] == built['modules']['correct']['shared_library']
        assert guarded['loaded_text'] == text_row
        if row['case'].startswith('shape-'):
            _, slot, size = row['case'].split('-')
            lengths = list(host.ROOT_BYTES)
            lengths[int(slot)] = int(size)
            assert guarded['root_lengths'] == lengths and guarded['all_roots_no_access']
            assert guarded['status'] == oracle.U64 - 21
        else:
            before = [bytes.fromhex(raw) for raw in guarded['before_hex']]
            after = [bytes.fromhex(raw) for raw in guarded['after_hex']]
            assert before == host.guard_inputs(row['case'])
            expected = oracle.model(*before)
            assert guarded['status'] == expected['status'] and after == before[:2] + [expected['output']]
            assert guarded['readonly_inputs'] and guarded['exact_active_ends_at_guard']
    assert report['correct_service_calls'] == counts['native_entry_calls'] + len(retained) + len(cases) == 1595
    return dict(status='SAVED_PASS', correct_service_calls=1595, compiled_wrong_module_calls=3,
                new_native_calls=0, new_guest_executions=0)


def verify(path):
    return verify_content(json.loads(Path(path).read_bytes()))


def corruption_controls(report):
    """The saved gate must reject damaged counts, custody and outcomes."""
    cases = {
        'wrong-public-export': lambda r: r.update(public_export='native_disk_init_shared_usercopy_plan'),
        'invented-native-calls': lambda r: r.update(correct_service_calls=1596),
        'missing-control': lambda r: r['compiled_controls'].pop(),
        'lost-wide-status': lambda r: r['compiled_controls'][1].update(status=oracle.U64 - 21),
        'retained-address-change': lambda r: r['retained_history'][1]['payload_addresses'].__setitem__(0, 1),
        'retained-status-change': lambda r: r['retained_history'][5].update(status=0),
        'missing-protected-call': lambda r: r['guarded'].pop(),
        'guest-credit': lambda r: r.update(guest_executions=1),
        'transfer-credit': lambda r: r.update(physical_transfer_calls=1),
        'ordinary-text-change': lambda r: r['loaded_native_text'].update(sha256='0' * 64),
    }
    for name, mutate in cases.items():
        candidate = copy.deepcopy(report)
        mutate(candidate)
        try:
            verify_content(candidate)
        except (AssertionError, KeyError, ValueError):
            pass
        else:
            raise AssertionError(('saved corruption accepted', name))
    return sorted(cases)


def build_scope_controls(report):
    """Reject forged runtime or wire-protocol claims before artifact replay."""
    built = json.loads(Path(report['build_report']['path']).read_bytes())
    cases = {
        'actual-runtime-graph': lambda r: r.update(actual_runtime_graph=True),
        'full-linux-pass': lambda r: r.update(full_linux_acceptance='PASS'),
        'mixed-profile-gate': lambda r: r.update(unified_mixed_profile_gate=True),
        'old-plan-version': lambda r: r['integration'].update(shared_plan_version=1),
        'old-plan-magic': lambda r: r['integration'].update(shared_plan_magic='HKUCP001'),
        'old-publication-epoch': lambda r: r['integration'].update(global_epoch_publication_offset=272),
        'wrong-plan-epoch-offset': lambda r: r['integration'].update(global_epoch_plan_offset=48),
        'privileged-object-in-ordinary-gate': lambda r: r['integration'].update(
            unchanged_ordinary_gate_did_not_admit_privileged_object=False),
    }
    for name, mutate in cases.items():
        candidate = copy.deepcopy(built)
        mutate(candidate)
        try:
            support.verify(candidate)
        except AssertionError:
            pass
        else:
            raise AssertionError(('forged build scope accepted', name))
    return sorted(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_bytes())
    result = verify_content(report)
    if args.controls:
        result['rejected_corruptions'] = corruption_controls(report)
        result['rejected_build_scope_corruptions'] = build_scope_controls(report)
    if args.output:
        assert not args.output.exists()
        support.save(args.output, result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
