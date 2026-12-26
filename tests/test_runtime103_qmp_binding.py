#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Protocol refusal controls and optional readback of original runtime103 logs."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import runtime103_qmp_binding as qmp


class Session:
    def __init__(self):
        self.rows, self.clock, self.sequence = [], 10, 0
        self.add('greeting', {'QMP': {'version': {'qemu': {'major': 10, 'minor': 0, 'micro': 13},
                                                'package': 'fixture'}, 'capabilities': ['oob']}})
        self.call('qmp_capabilities', {})

    def add(self, kind, value):
        self.clock += 10
        self.rows.append(dict(kind=kind, value=value, monotonic_ns=self.clock))

    def event(self, name='STOP'):
        self.add('response', {'event': name, 'data': {}, 'timestamp': {'seconds': 1, 'microseconds': 3}})

    def call(self, command, result, arguments=None, event=False):
        self.sequence += 1
        request = dict(execute=command, id=self.sequence)
        if arguments is not None:
            request['arguments'] = arguments
        self.add('request', request)
        if event:
            self.event({'quit': 'SHUTDOWN', 'cont': 'RESUME'}.get(command, 'STOP'))
        self.add('response', dict(id=self.sequence, **{'return': result}))

    def human(self, command, result):
        self.call('human-monitor-command', result, {'command-line': command})

    def snapshot(self, ordinal=0):
        self.call('stop', {}, event=True)
        cpu, pic = 'cpu-' + str(ordinal), 'pic-' + str(ordinal)
        self.human('info registers', cpu)
        self.call('query-status', {'running': False, 'status': 'paused'})
        self.human('info pic', pic)
        self.clock += 5
        stopped = self.clock
        row = dict(address=0x1000, bytes=16, file={'path': '/owned/with space/snapshot-%d.bin' % ordinal},
                   monitor_response='')
        self.human(qmp.dump_command(row), '')
        return dict(stopped_monotonic_ns=stopped, cpu_text=cpu, pic_text=pic, dumps=[row])

    def finish(self):
        self.call('quit', {}, event=True)
        return self

    def raw(self):
        return ''.join(json.dumps(row) + '\n' for row in self.rows)

    def parsed(self):
        return qmp.read_journal(self.raw(), 0, self.clock + 100)


class ProtocolControls(unittest.TestCase):
    def fixture(self):
        session = Session()
        session.human('xp /1gx 0x1000', '0000000000001000: 0x0000000000000001\r\n')
        snapshot = session.snapshot()
        session.finish()
        return session, snapshot

    def test_complete_session_keeps_async_events(self):
        session, snapshot = self.fixture()
        report = qmp.bind_observations(session.parsed(), [snapshot],
                                      allowed_physical_reads=['xp /1gx 0x1000'])
        self.assertEqual(report['qmp_events'], 2)
        self.assertEqual(report['bound_physical_dump_commands'], 1)

    def test_events_between_commands_are_not_replies(self):
        session = Session()
        session.event('DEVICE_TRAY_MOVED')
        snapshot = session.snapshot()
        session.finish()
        self.assertEqual(len(session.parsed()['events']), 3)
        qmp.bind_observations(session.parsed(), [snapshot])

    def test_duplicate_and_unmatched_replies_are_rejected(self):
        for value in ({'id': 1, 'return': {}}, {'id': 99, 'return': {}}):
            with self.subTest(value=value):
                session = Session()
                session.add('response', value)
                session.finish()
                with self.assertRaises(ValueError):
                    session.parsed()

    def test_control_events_cannot_resume_an_observed_snapshot(self):
        session = Session()
        session.snapshot()
        session.event('RESUME')
        session.finish()
        with self.assertRaises(ValueError):
            session.parsed()
        for name in ('STOP', 'RESUME', 'SHUTDOWN'):
            session = Session()
            session.event(name)
            session.finish()
            with self.subTest(name=name), self.assertRaises(ValueError):
                session.parsed()

    def test_duplicate_control_event_is_rejected(self):
        session = Session()
        session.snapshot()
        session.event('STOP')
        session.finish()
        with self.assertRaises(ValueError):
            session.parsed()

    def test_missing_error_and_ambiguous_replies_are_rejected(self):
        for value in ({'id': 1}, {'id': 1, 'error': {'class': 'GenericError', 'desc': 'failed'}},
                      {'id': 1, 'return': {}, 'error': {}}, {'id': 1, 'return': {}, 'event': 'STOP'}):
            with self.subTest(value=value):
                session = Session().finish()
                session.rows[2]['value'] = value
                with self.assertRaises(ValueError):
                    session.parsed()

    def test_reply_and_request_ids_have_exact_integer_type(self):
        for bad in (True, 1.0, '1', None, 0, -1, 2):
            for index in (1, 2):
                with self.subTest(bad=bad, index=index):
                    session = Session().finish()
                    session.rows[index]['value']['id'] = bad
                    with self.assertRaises(ValueError):
                        session.parsed()

    def test_outstanding_and_truncated_requests_are_rejected(self):
        session = Session().finish()
        session.rows.pop(2)
        with self.assertRaises(ValueError):
            session.parsed()
        for trim in (1, 2, 3):
            session = Session().finish()
            del session.rows[-trim:]
            with self.assertRaises(ValueError):
                session.parsed()

    def test_greeting_is_unique_and_first(self):
        for change in ('missing', 'duplicate', 'malformed'):
            session = Session().finish()
            if change == 'missing':
                session.rows.pop(0)
            elif change == 'duplicate':
                session.rows[2] = copy.deepcopy(session.rows[0])
            else:
                session.rows[0]['value']['QMP']['capabilities'] = ['oob', 'oob']
            with self.subTest(change=change), self.assertRaises(ValueError):
                session.parsed()

    def test_json_ambiguity_and_nonfinite_numbers_are_rejected(self):
        for raw in ('{"x": 1, "x": 2}', '{"outer":{"x":1,"x":2}}',
                    '{"x":NaN}', '{"x":Infinity}', '{"x":-Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                qmp.strict_json(raw)
        session = Session().finish()
        with self.assertRaises(ValueError):
            qmp.read_journal(session.raw()[:-1], 0, 10000)
        with self.assertRaises(ValueError):
            qmp.read_journal(session.raw() + '\n', 0, 10000)

    def test_journal_rows_and_timestamps_are_checked(self):
        for change in ('unknown-kind', 'unknown-field', 'backwards', 'before-start', 'after-finish', 'float'):
            session = Session().finish()
            if change == 'unknown-kind':
                session.rows[2]['kind'] = 'ignored'
            elif change == 'unknown-field':
                session.rows[2]['discarded'] = 1
            elif change == 'backwards':
                session.rows[2]['monotonic_ns'] = 1
            elif change == 'before-start':
                session.rows[0]['monotonic_ns'] = -1
            elif change == 'after-finish':
                session.rows[-1]['monotonic_ns'] = 1000000
            else:
                session.rows[2]['monotonic_ns'] = 40.0
            with self.subTest(change=change), self.assertRaises(ValueError):
                session.parsed()

    def test_event_schema_cannot_hide_a_reply(self):
        for bad in ({'event': 'STOP', 'id': 9}, {'event': 'STOP', 'return': {}},
                    {'event': 'STOP', 'error': {}}, {'event': '', 'data': {}},
                    {'event': 'STOP', 'data': []},
                    {'event': 'STOP', 'timestamp': {'seconds': 1, 'microseconds': 1000000}}):
            session = Session()
            session.add('response', bad)
            session.finish()
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                session.parsed()

    def test_monitor_grammar_rejects_prefix_and_suffix_injection(self):
        invalid = ['info registers; quit', 'info pic extra', 'xp /1gx 0x1000; quit',
                   'xp /0gx 0x1000', 'pmemsave 0x0 8 "/a"; quit', 'pmemsave 0x0 8 "a"',
                   'pmemsave 0x0 8 "/a\\b"', 'pmemsave 0x0 8 "/a\nb"', 'xp /1gx 0xffffffffffffffff']
        for command in invalid:
            with self.subTest(command=command), self.assertRaises(ValueError):
                qmp.monitor_command(command)
        self.assertEqual(qmp.monitor_command('pmemsave 0x0 8 "/a b"')[0], 'pmemsave')

    def test_monitor_result_types_and_errors_are_rejected(self):
        for command, value in (('info pic', {}), ('pmemsave 0x1000 8 "/owned/out"', 'Error: failed')):
            session = Session()
            session.human(command, value)
            session.finish()
            with self.subTest(command=command), self.assertRaises(ValueError):
                session.parsed()

    def test_physical_response_checks_addresses_count_and_entire_text(self):
        for reply in ('0000000000001008: 0x01\r\n', '0000000000001000: 0x01 0x02\r\n',
                      'garbage 0x01', '0000000000001000: 0x01\r\nignored',
                      '0000000000001000: 0x10000000000000000\r\n'):
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                qmp.physical_words('xp /1gx 0x1000', reply)
        self.assertEqual(qmp.physical_words('xp /3gx 0x1000',
            '0000000000001000: 0x01 0x02\r\n0000000000001010: 0x03\r\n'), [1, 2, 3])

    def test_status_must_agree_with_completed_stop(self):
        for result in ({'running': True, 'status': 'running'}, {'running': 0, 'status': 'paused'},
                       {'running': False}, {'running': False, 'status': 'paused', 'unknown': 1}):
            session = Session()
            session.call('stop', {})
            session.call('query-status', result)
            session.finish()
            with self.subTest(result=result), self.assertRaises(ValueError):
                session.parsed()


class SnapshotControls(unittest.TestCase):
    def fixture(self):
        session = Session()
        first = session.snapshot()
        session.call('cont', {}, event=True)
        second = session.snapshot(1)
        session.finish()
        return session, [first, second]

    def test_two_stopped_intervals_are_bound_separately(self):
        session, snapshots = self.fixture()
        report = qmp.bind_observations(session.parsed(), snapshots)
        self.assertEqual(report['bound_saved_snapshots'], 2)
        self.assertEqual(report['bound_physical_dump_commands'], 2)

    def test_cross_snapshot_cpu_pic_and_dump_reuse_is_rejected(self):
        for key in ('cpu_text', 'pic_text', 'dumps', 'stopped_monotonic_ns'):
            session, snapshots = self.fixture()
            snapshots[1][key] = copy.deepcopy(snapshots[0][key])
            with self.subTest(key=key), self.assertRaises(ValueError):
                qmp.bind_observations(session.parsed(), snapshots)

    def test_snapshot_requires_stopped_read_order(self):
        session, snapshots = self.fixture()
        snapshots[0]['stopped_monotonic_ns'] = 1
        with self.assertRaises(ValueError):
            qmp.bind_observations(session.parsed(), snapshots)

    def test_duplicate_dump_request_is_rejected(self):
        session = Session()
        snapshot = session.snapshot()
        session.human(qmp.dump_command(snapshot['dumps'][0]), '')
        session.finish()
        with self.assertRaises(ValueError):
            qmp.bind_observations(session.parsed(), [snapshot])

    def test_unrecorded_memory_dump_is_rejected(self):
        session = Session()
        snapshot = session.snapshot()
        session.human('pmemsave 0x1000 8 "/unaccounted"', '')
        session.finish()
        with self.assertRaises(ValueError):
            qmp.bind_observations(session.parsed(), [snapshot])

    def test_running_dump_cannot_be_a_stopped_snapshot(self):
        session = Session()
        row = dict(address=0, bytes=8, file={'path': '/prediction'}, monitor_response='')
        session.human(qmp.dump_command(row), '')
        snapshot = session.snapshot()
        snapshot['dumps'] = [row]
        session.finish()
        with self.assertRaises(ValueError):
            qmp.bind_observations(session.parsed(), [snapshot])

    def test_retry_cpu_capture_is_allowed_only_with_resume(self):
        session = Session()
        session.call('stop', {})
        session.human('info registers', 'rejected-cpl0')
        session.call('cont', {})
        snapshot = session.snapshot()
        session.finish()
        qmp.bind_observations(session.parsed(), [snapshot])
        snapshot['cpu_text'] = 'rejected-cpl0'
        with self.assertRaises(ValueError):
            qmp.bind_observations(session.parsed(), [snapshot])

    def test_prediction_dump_and_polling_read_inventory_are_closed(self):
        session = Session()
        row = dict(address=0, bytes=8, file={'path': '/prediction'}, monitor_response='')
        session.human(qmp.dump_command(row), '')
        session.human('xp /1gx 0x1000', '0000000000001000: 0x01\r\n')
        snapshot = session.snapshot()
        session.finish()
        qmp.bind_observations(session.parsed(), [snapshot], prediction_dumps=[row],
                              allowed_physical_reads=['xp /1gx 0x1000'])
        with self.assertRaises(ValueError):
            qmp.bind_observations(session.parsed(), [snapshot], prediction_dumps=[row])

    def test_snapshot_order_is_strict(self):
        session, snapshots = self.fixture()
        with self.assertRaises(ValueError):
            qmp.bind_observations(session.parsed(), list(reversed(snapshots)))


def original_readback(path, output):
    """Read the immutable original logs; do not relabel their source generation."""
    import test_guest_disk_init_device_prepare_string_v1 as guest
    path = Path(path).resolve()
    original_bytes = path.read_bytes()
    original = qmp.strict_json(original_bytes)
    qmp.require(original['schema'] == guest.SCHEMA and original['status'] == 'PASS' and
                original['full_matrix_qualified'] is True and
                [row['case'] for row in original['results']] == guest.cases(),
                'Expected the retained complete original34 campaign')
    original_output = Path(original['output'])
    qmp.require(guest.artifacts(original_output) == original['artifact_files'],
                'Original artifact inventory changed before strict readback')
    built = json.loads(guest.read_receipt(original['runtime_report']))
    guest.configure(built)
    results = []
    for row in original['results']:
        case, result = row['case'], row['result']
        case_dir = Path(original['output']) / case['name']
        observed = guest.machine_binding(case_dir, case, result['machine'], built,
            result['fixture'], original['tools']['qemu']['path'], result.get('module'))
        for key, value in row['machine_binding'].items():
            qmp.require(observed[key] == value, 'Original machine binding changed: ' + key)
        results.append(dict(case=case['name'], binding=observed))
    controls = []
    for group, field, value in (('readonly', 'variant', 'b'), ('readonly', 'actual_syscall_goal', 1),
            ('process', 'full_stat_records_observed', False), ('timer', 'user_delay_iterations', 1)):
        row = next(row for row in original['results'] if row['case']['group'] == group and row['case']['variant'] == 'a')
        result = copy.deepcopy(row['result'])
        result['fixture']['program'][field] = value
        try:
            guest.stimulus_binding(Path(original['output']) / row['case']['name'],
                row['case'], result['fixture'], result.get('module'))
        except ValueError:
            controls.append(group + '-' + field)
        else:
            raise AssertionError('Changed stimulus accepted: ' + field)
    qmp.require(path.read_bytes() == original_bytes, 'Original report changed during readback')
    qmp.require(guest.artifacts(original_output) == original['artifact_files'],
                'Original artifact inventory changed during strict readback')
    report = dict(schema='heptakernel.runtime103-strict-qmp-readback.v1', status='PASS',
        original_report=guest.identity(path), original_generation_preserved=True,
        saved_cases=len(results), qmp_requests=sum(row['binding']['qmp_requests'] for row in results),
        qmp_events=sum(row['binding']['qmp_events'] for row in results),
        saved_snapshots=sum(row['binding']['bound_saved_snapshots'] for row in results),
        physical_dump_commands=sum(row['binding']['bound_physical_dump_commands'] for row in results),
        stimulus_refusal_controls=controls, results=results, new_guest_executions=0, new_native_calls=0,
        full_runtime_requalification=False, default_profile_changed=False,
        source_inputs={str(p.relative_to(ROOT)): guest.identity(p) for p in
            (Path(__file__).resolve(), Path(guest.__file__).resolve(), Path(qmp.__file__).resolve())})
    if output is not None:
        output = Path(output).resolve()
        with output.open('x') as stream:
            json.dump(report, stream, sort_keys=True, indent=2, allow_nan=False)
            stream.write('\n')
    print(json.dumps({key: report[key] for key in ('status', 'saved_cases', 'qmp_requests', 'qmp_events',
        'saved_snapshots', 'physical_dump_commands', 'stimulus_refusal_controls', 'new_guest_executions')}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original-guest-report', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    if not result.wasSuccessful():
        raise SystemExit(1)
    if args.original_guest_report:
        original_readback(args.original_guest_report, args.output)


if __name__ == '__main__':
    main()
