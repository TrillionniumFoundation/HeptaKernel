#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""QMP transport retaining exact wire messages beside the parsed journal.

The interface matches the retained disk runtime observer. A new caller can use
this transport without changing the retained observer module or guest image.
Saved binding parses the original bytes again, including duplicate-key checks.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import time

from runtime103_qmp_binding import (integer, monitor_command, physical_words,
                                   read_journal, require, strict_json)

LIMIT = 1 << 20


def identity(path):
    import hashlib
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def bound_journal(journal, wire, started_ns, finished_ns):
    """Reparse every wire line and bind it to the recorded decoded message."""
    journal, wire = bytes(journal), bytes(wire)
    require(journal.endswith(b'\n') and wire.endswith(b'\n'),
            'Truncated QMP journal or wire transcript')
    rows, raw_rows = journal.splitlines(), wire.splitlines()
    require(rows and len(rows) == len(raw_rows), 'QMP wire/journal inventory differs')
    for saved, encoded in zip(rows, raw_rows, strict=True):
        row, raw = strict_json(saved), strict_json(encoded)
        require(type(raw) is dict and set(raw) == {'kind', 'monotonic_ns', 'raw'} and
                type(raw['raw']) is str and raw['raw'].endswith('\n') and
                0 < len(raw['raw'].encode('utf-8')) < LIMIT,
                'Invalid original QMP wire record')
        require(row == dict(kind=raw['kind'], monotonic_ns=raw['monotonic_ns'],
                            value=strict_json(raw['raw'])),
                'Original QMP bytes and decoded message differ')
    return read_journal(journal, started_ns, finished_ns)


class QMP:
    """Synchronous read-only observations with explicit stop/resume/quit."""

    def __init__(self, connection, output, wire_output=None):
        self.connection = connection
        self.sequence = 0
        self.events = []
        self.closed = False
        self.paused = False
        try:
            # Under host scheduling pressure QEMU can take longer than one
            # normal command interval to finish starting the monitor.
            startup = int(os.environ.get("HEPTA_QMP_STARTUP_SECONDS", "4"))
            require(4 <= startup <= 60, "QMP startup timeout out of range")
            connection.settimeout(startup)
            self.stream = connection.makefile('rb', buffering=0)
            output = Path(output)
            self.journal = output.open('x', encoding='utf-8')
            destination = Path(wire_output) if wire_output else output.with_name(output.stem + '-wire.jsonl')
            self.wire = destination.open('x', encoding='utf-8')
            greeting = self.receive('greeting')
            require(type(greeting) is dict and set(greeting) == {'QMP'}, 'Invalid QMP greeting')
            qmp = greeting['QMP']
            require(type(qmp) is dict and set(qmp) == {'version', 'capabilities'},
                    'Invalid QMP greeting fields')
            version = qmp['version']
            require(type(version) is dict and set(version) == {'qemu', 'package'} and
                    type(version['package']) is str and type(version['qemu']) is dict and
                    set(version['qemu']) == {'major', 'minor', 'micro'} and
                    all(integer(value) for value in version['qemu'].values()),
                    'Invalid QMP version')
            caps = qmp['capabilities']
            require(type(caps) is list and all(type(v) is str for v in caps) and
                    len(caps) == len(set(caps)), 'Invalid QMP capabilities')
            self.command('qmp_capabilities')
            connection.settimeout(4)
        except BaseException:
            self.close()
            raise

    def record(self, kind, raw):
        when = time.monotonic_ns()
        text = raw.decode('utf-8')
        self.wire.write(json.dumps(dict(kind=kind, monotonic_ns=when, raw=text),
                                   allow_nan=False) + '\n')
        self.wire.flush()
        value = strict_json(raw)
        self.journal.write(json.dumps(dict(kind=kind, monotonic_ns=when, value=value),
                                      allow_nan=False) + '\n')
        self.journal.flush()
        return value

    def receive(self, kind='response'):
        raw = self.stream.readline(LIMIT)
        require(raw and raw.endswith(b'\n') and len(raw) < LIMIT,
                'Incomplete or excessive QMP wire message')
        return self.record(kind, raw)

    def command(self, execute, arguments=None):
        require(not self.closed, 'QMP session already quit')
        require(execute in ('qmp_capabilities', 'query-status', 'stop', 'cont', 'quit',
                            'human-monitor-command'), 'Unsupported QMP operation')
        require((execute == 'qmp_capabilities') is (self.sequence == 0),
                'QMP capabilities must be negotiated once')
        if execute == 'human-monitor-command':
            require(type(arguments) is dict and set(arguments) == {'command-line'},
                    'Invalid HMP arguments')
            monitor_command(arguments['command-line'])
        else:
            require(arguments is None, 'Unexpected QMP arguments')
        require(execute != 'stop' or not self.paused, 'QMP session is already stopped')
        require(execute != 'cont' or self.paused, 'QMP session is already running')
        self.sequence += 1
        request = dict(execute=execute, id=self.sequence)
        if arguments is not None:
            request['arguments'] = arguments
        raw = (json.dumps(request, allow_nan=False) + '\n').encode('utf-8')
        self.record('request', raw)
        self.connection.sendall(raw)
        while True:
            reply = self.receive()
            require(type(reply) is dict, 'QMP reply is not an object')
            if 'event' in reply:
                require(set(reply) <= {'event', 'data', 'timestamp'} and
                        type(reply['event']) is str and reply['event'] and
                        ('data' not in reply or type(reply['data']) is dict),
                        'Ambiguous QMP event/response')
                self.events.append(reply)
                continue
            require(set(reply) == {'id', 'return'} and type(reply['id']) is int and
                    reply['id'] == self.sequence, 'QMP error or unmatched response')
            result = reply['return']
            if execute == 'human-monitor-command':
                require(type(result) is str, 'HMP response is not text')
                kind, _ = monitor_command(arguments['command-line'])
                if kind == 'xp':
                    physical_words(arguments['command-line'], result)
                elif kind == 'pmemsave':
                    require(result == '', 'Physical dump returned a monitor error')
            elif execute == 'query-status':
                require(type(result) is dict and {'running', 'status'} <= set(result) <=
                        {'running', 'status', 'singlestep'} and
                        type(result['running']) is bool and type(result['status']) is str and
                        ('singlestep' not in result or type(result['singlestep']) is bool) and
                        result['running'] is (not self.paused), 'QMP status contradicts stopped state')
            else:
                require(type(result) is dict and not result, 'Unexpected QMP command result')
            if execute == 'stop':
                self.paused = True
            elif execute == 'cont':
                self.paused = False
            elif execute == 'quit':
                self.closed = True
            return result

    def human(self, text):
        return self.command('human-monitor-command', {'command-line': text})

    def physical(self, address, count=1):
        require(integer(address) and integer(count, 1), 'Invalid physical read extent')
        command = 'xp /%dgx 0x%x' % (count, address)
        return physical_words(command, self.human(command))

    def dump(self, address, size, path):
        path = Path(path).resolve()
        require(not path.exists(), 'Physical dump destination already exists')
        response = self.human('pmemsave 0x%x %d "%s"' % (address, size, path))
        require(response == '' and path.is_file() and path.stat().st_size == size,
                'Physical dump file is missing or incomplete')
        return dict(address=address, bytes=size, file=identity(path), monitor_response=response)

    def close(self):
        for name in ('stream', 'connection', 'journal', 'wire'):
            stream = getattr(self, name, None)
            if stream is not None:
                stream.close()
