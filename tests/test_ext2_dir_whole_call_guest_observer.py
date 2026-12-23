#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject saved whole-call trace corruption without executing a native subject."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Observer controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import ext2_dir_whole_call_guest_observer as observer
import test_ext2_dir_whole_call_guest as runner


def controls(report_path, output):
    output.mkdir(parents=True, exist_ok=False)
    original = runner.identity(report_path)
    report = json.loads(report_path.read_bytes())
    assert report['schema'] == runner.SCHEMA and report['status'] == 'PASS'

    def verify_original_sources():
        # This new observer-control entry point is the sole extra imported
        # project module. The original guest source set and bytes stay exact.
        own = Path(__file__).resolve().relative_to(ROOT).as_posix()
        actual = {str(p.relative_to(ROOT)) for p in runner.source_paths()}
        assert actual == set(report['sources']) | {own}
        for name, row in report['sources'].items():
            path = ROOT/name
            assert runner.identity(path) == row
            assert (Path(report['output'])/'inputs'/name).read_bytes() == path.read_bytes()

    verify_original_sources()
    case = next(c for c in observer.cases() if c['name'] == 'whole-real-root')
    guest = next(g for g in report['guest_results']
        if (g['case'], g['board']) == (case['name'], 'pc'))
    built = report['builds'][case['name']]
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
    begin = next(o for o in observations if o['entry'] == 'begin')
    copying = next(o for o in observations if o['entry'] == 'copy' and o['return_code'] == 2)
    continuation = next(o for o in observations if o['entry'] == 'finalize' and o['return_code'] == 1)

    def root_at(record, name, offset=0):
        row = next(r for r in record['roots'] if r['name'] == name)
        assert 0 <= offset < row['bytes']
        return row['stream_offset'] + offset

    root_bytes = sum(r['bytes'] for r in observations[0]['roots'])
    footer = len(observations) * (256 + root_bytes)
    assert trace[footer:footer+8] == b'DCOEND01'
    device = footer + 256
    disk = device + 256
    native = disk + len(case['image']) + 64
    stimulus = native + built['binding']['complete_native_text']['bytes']
    locations = [
        ('native-return-header', begin['stream_offset'] + 16),
        ('native-action-code', begin['stream_offset'] + 40),
        ('preserved-public-count', root_at(continuation, 'raw', 32 + 88)),
        ('intermediate-publication', root_at(copying, 'raw', 32 + 112)),
        ('retained-whole-total', root_at(continuation, 'system', 32 + 80640 + 32)),
        ('unused-owner-byte', root_at(observations[0], 'owner', 32 + 1336191)),
        ('user-page-byte', root_at(continuation, 'physical-0x1803000', 32 + 136)),
        ('root-canary', root_at(begin, 'raw')),
        ('page-table-present-bit', root_at(begin, 'tables')),
        ('bottom-stack-guard', root_at(begin, 'stack-guard')),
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
    assert len(rows) == 18 and not native_events
    assert runner.identity(report_path) == original
    assert runner.identity(trace_path) == guest['trace']
    assert runner.identity(linked_path) == built['linked']
    verify_original_sources()
    result = dict(schema='heptakernel.directory-whole-call-observer-controls.v1',
        status='PASS', source=runner.identity(__file__), original_report=original,
        trace=guest['trace'], linked=built['linked'], case=case['name'], board='pc',
        positive_native_returns_rechecked=positive['native_returns'],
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
