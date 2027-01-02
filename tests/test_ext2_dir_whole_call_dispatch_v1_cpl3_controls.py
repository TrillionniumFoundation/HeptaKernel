#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject saved real-CPL3 whole-call trace corruption without native execution."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Observer controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import ext2_dir_whole_call_dispatch_v1_cpl3_observer as observer
import test_ext2_dir_whole_call_dispatch_v1_cpl3 as runner


def controls(report_path, output):
    output.mkdir(parents=True, exist_ok=False)
    original = runner.identity(report_path)
    report = json.loads(report_path.read_bytes())
    assert report['schema'] == runner.SCHEMA and report['status'] == 'PASS'

    def verify_original_sources():
        # This entry point was declared before freezing the original cohort.
        # Replay requires the identical complete source set and every byte.
        own = Path(__file__).resolve().relative_to(ROOT).as_posix()
        actual = {str(p.relative_to(ROOT)) for p in runner.source_paths()}
        assert actual == set(report['sources']) and own in actual
        for name, row in report['sources'].items():
            path = ROOT/name
            assert runner.identity(path) == row
            assert (Path(report['output'])/'inputs'/name).read_bytes() == path.read_bytes()

    verify_original_sources()
    case = next(c for c in observer.cases() if c['name'] == 'whole-129-records')
    guest = next(g for g in report['guest_results']
        if (g['case'], g['board']) == (case['name'], 'pc'))
    built = report['builds'][case['name']]
    case = observer.build.apply_user(case, built['user'])
    trace_path, linked_path = Path(guest['trace']['path']), Path(built['linked']['path'])
    assert runner.identity(trace_path) == guest['trace']
    assert runner.identity(linked_path) == built['linked']
    trace, linked = trace_path.read_bytes(), linked_path.read_bytes()
    native_events = []

    def audit(event, args):
        if event in ('subprocess.Popen', 'ctypes.dlopen'):
            native_events.append(dict(event=event, arguments=repr(args)))
            raise AssertionError('Saved observer controls must not launch or load native code')

    sys.addaudithook(audit)
    positive = observer.observe(trace, case, built['binding'], linked)
    assert positive == guest['observation']
    observations = positive['observations']
    dispatch = next(o for o in observations if o['entry'] == 'dispatch')
    assert positive['one_outer_hia_call_per_user_call'] is True
    assert positive['observed_dispatcher_returns'] == len(case['frames'])

    def root_at(record, name, offset=0):
        row = next(r for r in record['roots'] if r['name'] == name)
        assert 0 <= offset < row['bytes']
        return row['stream_offset'] + offset

    root_bytes = sum(r['bytes'] for r in observations[0]['roots'])
    captures = positive['captures']
    entered = next(c for c in captures if c['kind'] == 'entry' and c['index'] == 0)
    returned = next(c for c in captures if c['kind'] == 'return' and c['index'] == 0)
    final_capture = captures[-1]
    assert positive['transactions'][0]['committed_records'] == 129
    assert positive['transactions'][0]['continued_batches'] >= 2
    footer = len(observations)*(256+root_bytes)+len(captures)*(256+160+root_bytes)+256
    assert trace[footer:footer+8] == b'DCOEND01'
    device = footer + 256
    disk = device + 256
    native = disk + len(case['image']) + 64
    stimulus = native + built['binding']['complete_native_text']['bytes']
    public_address = observer.reference.get(case['frames'][0], 80)
    assert case['expected_transactions'][0]['signed_result'] == 129*24
    query = observer.reference.base.plan_request(public_address+63*24+8, 8)
    resolved = observer.reference.usercopy.model(query, case['system'][:65600], bytes(192))
    assert resolved['status'] == 0 and resolved['prefix'] == 8
    _, predecessor_page, predecessor_offset, width, *_ = resolved['segments'][0]
    assert width == 8
    user_data_page = observer.reference.usercopy.owner_model(case['system'][:65600])['initial'][0]
    setup_row = next(row for row in observations if row['entry'] == 'syscall_start')
    setup_at = setup_row['stream_offset']+256+root_bytes
    assert trace[setup_at:setup_at+8] == b'DCPSET01'
    locations = [
        ('native-return-header', dispatch['stream_offset'] + 16),
        ('native-action-code', dispatch['stream_offset'] + 40),
        ('preserved-public-count', root_at(dispatch, 'context', 32 + observer.build.SYSTEM_BYTES + 88)),
        ('final-publication-result', root_at(dispatch, 'context', 32 + observer.build.SYSTEM_BYTES + 112)),
        ('retained-whole-total', root_at(dispatch, 'context', 32 + 80640 + 32)),
        ('unused-owner-byte', root_at(observations[0], 'owner', 32 + 1336191)),
        ('user-page-byte', root_at(dispatch, 'physical-0x1803000', 32 + 136)),
        ('capture-frame-pointer', entered['stream_offset']+40),
        ('capture-stack-pointer', entered['stream_offset']+48),
        ('capture-code-selector', entered['stream_offset']+96),
        ('captured-original-count', entered['stream_offset']+256+88),
        ('restored-return-result', returned['stream_offset']+256+112),
        ('restored-nonresult-register', returned['stream_offset']+256+72),
        ('restored-user-rip', returned['stream_offset']+256+120),
        ('cross-batch-predecessor-cookie', root_at(returned,
            'physical-'+hex(predecessor_page), 32+predecessor_offset)),
        ('actual-user-register-store', root_at(final_capture,
            'physical-'+hex(user_data_page), 32+112)),
        ('native-syscall-setup', setup_at+48),
        ('root-canary', root_at(dispatch, 'context')),
        ('page-table-present-bit', root_at(dispatch, 'tables')),
        ('bottom-stack-guard', root_at(dispatch, 'stack-guard')),
        ('complete-final-header', footer + 16),
        ('device-context', device),
        ('read-only-device-image', disk + 32 + 1024),
        ('loaded-native-text', native),
        ('loaded-stimulus', stimulus),
        ('final-stack-guard', len(trace) - 1),
    ]
    rows = []

    def rejected(name, changed, offset=None):
        caught = None
        try:
            observer.observe(changed, case, built['binding'], linked)
        except AssertionError as error:
            caught = repr(error)
        assert caught is not None, name
        rows.append(dict(name=name, rejected=True, exception=caught,
            changed_offset=offset, synthetic_trace_only=True,
            new_native_calls=0, new_guest_executions=0))

    for name, offset in locations:
        assert 0 <= offset < len(trace)
        changed = bytearray(trace)
        changed[offset] ^= 1
        rejected(name, bytes(changed), offset)
    rejected('truncated-final-record', trace[:-1])
    rejected('unexpected-trailing-byte', trace + b'\x00')
    dispatch_start = dispatch['stream_offset']
    dispatch_end = dispatch_start + 256 + root_bytes
    rejected('duplicate-outer-dispatch-return',
        trace[:dispatch_end] + trace[dispatch_start:dispatch_end] + trace[dispatch_end:], dispatch_end)
    rejected('missing-outer-dispatch-return',
        trace[:dispatch_start] + trace[dispatch_end:], dispatch_start)
    assert len(rows) == 30 and not native_events
    assert runner.identity(report_path) == original
    assert runner.identity(trace_path) == guest['trace']
    assert runner.identity(linked_path) == built['linked']
    verify_original_sources()
    result = dict(schema='heptakernel.directory-whole-dispatch-cpl3-observer-controls.v1',
        status='PASS', source=runner.identity(__file__), original_report=original,
        trace=guest['trace'], linked=built['linked'], case=case['name'], board='pc',
        positive_native_returns_rechecked=positive['native_returns'],
        positive_capture_entries_rechecked=positive['actual_cpl3_capture_entries'],
        positive_user_returns_rechecked=positive['actual_cpl3_user_returns'],
        controls=rows, rejected_controls=len(rows),
        new_compiler_processes=0, new_native_calls=0, new_guest_executions=0,
        synthetic_trace_controls_only=True, native_fault_injection_qualified=False,
        default_runtime_integrated=False, full_linux_acceptance='HOLD')
    runner.write(output/'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = controls(args.report.resolve(), args.output.resolve())
    print(json.dumps({key:result[key] for key in ('status', 'rejected_controls',
        'positive_native_returns_rechecked', 'new_native_calls', 'new_guest_executions')}, sort_keys=True))


if __name__ == '__main__':
    main()
