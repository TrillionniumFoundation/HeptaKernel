#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Socketpair protocol controls; no compiler, native target or guest runs."""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from disk_init_strict_qmp_transport import QMP, bound_journal
from runtime103_qmp_binding import monitor_command, strict_json

GREETING = dict(QMP=dict(version=dict(qemu=dict(major=10, minor=0, micro=13),
                                     package='fixture'), capabilities=[]))


@contextmanager
def peer(override=None, *, events=False):
    client, server = socket.socketpair()
    errors = []
    def worker():
        stream = server.makefile('rb', buffering=0)
        def send(value):
            server.sendall(value if isinstance(value, bytes) else
                           (json.dumps(value) + '\r\n').encode())
        try:
            send(GREETING)
            paused = False
            while True:
                raw = stream.readline()
                if not raw:
                    return
                request = strict_json(raw)
                operation = request['execute']
                changed = override(request) if override else None
                if changed is not None:
                    send(changed)
                    continue
                if operation == 'stop':
                    paused = True
                elif operation == 'cont':
                    paused = False
                result = {}
                if operation == 'query-status':
                    result = dict(running=not paused, status='paused' if paused else 'running')
                elif operation == 'human-monitor-command':
                    kind, extent = monitor_command(request['arguments']['command-line'])
                    if kind == 'xp':
                        address, count = extent
                        result = '%016x:' % address + ''.join(' 0x%016x' % (i + 1) for i in range(count)) + '\r\n'
                    elif kind == 'pmemsave':
                        _, count, path = extent
                        Path(path).write_bytes(bytes(range(count)))
                        result = ''
                    else:
                        result = 'fixture ' + kind + '\r\n'
                if events and operation in ('stop', 'cont', 'quit'):
                    send(dict(event={'stop': 'STOP', 'cont': 'RESUME', 'quit': 'SHUTDOWN'}[operation],
                              data={}, timestamp=dict(seconds=1, microseconds=2)))
                send(dict(id=request['id'], **{'return': result}))
                if operation == 'quit':
                    return
        except (BrokenPipeError, ConnectionResetError):
            pass
        except BaseException as error:
            errors.append(error)
        finally:
            stream.close()
            server.close()
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        yield client
    finally:
        client.close()
        thread.join(3)
        if thread.is_alive():
            server.close()
            raise AssertionError('QMP fixture peer did not terminate')
        if errors:
            raise errors[0]


class StrictQMPTransportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='strict-qmp-control-')
        self.folder = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def complete(self):
        start = time.monotonic_ns()
        with peer(events=True) as connection:
            monitor = QMP(connection, self.folder / 'qmp.jsonl')
            try:
                self.assertEqual(monitor.physical(0x1000, 2), [1, 2])
                monitor.command('stop')
                self.assertFalse(monitor.command('query-status')['running'])
                self.assertEqual(monitor.human('info registers'), 'fixture info registers\r\n')
                dumped = monitor.dump(0x2000, 8, self.folder / 'dump.bin')
                self.assertEqual(dumped['file']['bytes'], 8)
                self.assertEqual((self.folder / 'dump.bin').read_bytes(), bytes(range(8)))
                monitor.command('cont')
                self.assertTrue(monitor.command('query-status')['running'])
                monitor.command('quit')
                with self.assertRaisesRegex(ValueError, 'already quit'):
                    monitor.command('query-status')
            finally:
                monitor.close()
        finish = time.monotonic_ns()
        journal = (self.folder / 'qmp.jsonl').read_bytes()
        wire = (self.folder / 'qmp-wire.jsonl').read_bytes()
        return journal, wire, start, finish

    def test_real_socket_exchange_and_complete_raw_binding(self):
        journal, wire, start, finish = self.complete()
        result = bound_journal(journal, wire, start, finish)
        self.assertEqual(len(result['transactions']), 9)
        self.assertEqual([row['value']['event'] for row in result['events']], ['STOP', 'RESUME', 'SHUTDOWN'])
        records = [strict_json(row) for row in wire.splitlines()]
        self.assertTrue(any(row['raw'].endswith('\r\n') for row in records))
        self.assertTrue(all(row['raw'].endswith('\n') for row in records))

    def test_duplicate_json_response_member_is_rejected_live(self):
        with peer(lambda _: b'{"id":1,"id":1,"return":{}}\n') as connection:
            with self.assertRaisesRegex(ValueError, 'Repeated JSON member'):
                QMP(connection, self.folder / 'qmp.jsonl')
        self.assertIn(b'\\"id\\":1,\\"id\\":1', (self.folder / 'qmp-wire.jsonl').read_bytes())

    def test_nonfinite_response_is_rejected_live(self):
        with peer(lambda _: b'{"id":1,"return":NaN}\n') as connection:
            with self.assertRaisesRegex(ValueError, 'Nonfinite JSON'):
                QMP(connection, self.folder / 'qmp.jsonl')

    def test_boolean_response_id_is_not_integer_id(self):
        with peer(lambda _: dict(id=True, **{'return': {}})) as connection:
            with self.assertRaisesRegex(ValueError, 'unmatched response'):
                QMP(connection, self.folder / 'qmp.jsonl')

    def test_error_response_is_not_success(self):
        with peer(lambda _: dict(id=1, error=dict(desc='refused'))) as connection:
            with self.assertRaisesRegex(ValueError, 'error or unmatched'):
                QMP(connection, self.folder / 'qmp.jsonl')

    def test_event_cannot_double_as_a_response(self):
        with peer(lambda _: dict(event='STOP', id=1, **{'return': {}})) as connection:
            with self.assertRaisesRegex(ValueError, 'Ambiguous QMP'):
                QMP(connection, self.folder / 'qmp.jsonl')

    def test_physical_response_address_is_bound(self):
        def change(request):
            if request['execute'] == 'human-monitor-command':
                return dict(id=request['id'], **{'return': '0000000000002000: 0x1\r\n'})
        with peer(change) as connection:
            monitor = QMP(connection, self.folder / 'qmp.jsonl')
            try:
                with self.assertRaisesRegex(ValueError, 'address differs'):
                    monitor.physical(0x1000)
            finally:
                monitor.close()

    def test_physical_dump_monitor_error_cannot_publish_success(self):
        def change(request):
            if request['execute'] == 'human-monitor-command':
                return dict(id=request['id'], **{'return': 'invalid address'})
        with peer(change) as connection:
            monitor = QMP(connection, self.folder / 'qmp.jsonl')
            try:
                with self.assertRaisesRegex(ValueError, 'monitor error'):
                    monitor.dump(0x1000, 8, self.folder / 'dump.bin')
            finally:
                monitor.close()

    def test_unsupported_commands_and_invalid_transitions_send_no_request(self):
        with peer() as connection:
            monitor = QMP(connection, self.folder / 'qmp.jsonl')
            try:
                for action in (lambda: monitor.command('cont'),
                               lambda: monitor.command('qmp_capabilities'),
                               lambda: monitor.command('system_reset'),
                               lambda: monitor.command('stop', {}),
                               lambda: monitor.human('xp /1gx 0x1000; stop')):
                    before = monitor.sequence
                    with self.assertRaises(ValueError):
                        action()
                    self.assertEqual(monitor.sequence, before)
                monitor.command('stop')
                with self.assertRaisesRegex(ValueError, 'already stopped'):
                    monitor.command('stop')
                monitor.command('quit')
            finally:
                monitor.close()

    def test_missing_reordered_and_truncated_wire_are_rejected(self):
        journal, wire, start, finish = self.complete()
        rows = wire.splitlines(keepends=True)
        swapped = rows.copy()
        swapped[1], swapped[2] = swapped[2], swapped[1]
        for changed in (b''.join(rows[:-1]), b''.join(swapped), wire[:-1]):
            with self.assertRaises(ValueError):
                bound_journal(journal, changed, start, finish)

    def test_duplicate_wire_json_cannot_be_hidden_by_decoded_log(self):
        journal, wire, start, finish = self.complete()
        rows = [strict_json(row) for row in wire.splitlines()]
        item = next(row for row in rows if row['kind'] == 'response' and '"id": 1' in row['raw'])
        item['raw'] = item['raw'].replace('"id": 1', '"id": 1, "id": 1')
        changed = ''.join(json.dumps(row) + '\n' for row in rows).encode()
        with self.assertRaisesRegex(ValueError, 'Repeated JSON member'):
            bound_journal(journal, changed, start, finish)

    def test_forged_decoded_reply_or_wire_timestamp_is_rejected(self):
        journal, wire, start, finish = self.complete()
        decoded = [strict_json(row) for row in journal.splitlines()]
        decoded[2]['value']['return'] = {'invented': 1}
        changed = ''.join(json.dumps(row) + '\n' for row in decoded).encode()
        with self.assertRaisesRegex(ValueError, 'decoded message differ'):
            bound_journal(changed, wire, start, finish)
        rows = [strict_json(row) for row in wire.splitlines()]
        rows[2]['monotonic_ns'] += 1
        changed = ''.join(json.dumps(row) + '\n' for row in rows).encode()
        with self.assertRaisesRegex(ValueError, 'decoded message differ'):
            bound_journal(journal, changed, start, finish)


if __name__ == '__main__':
    unittest.main()
