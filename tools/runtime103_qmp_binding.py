#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict replay of the synchronous runtime103 QMP observation protocol.

The original live driver stays frozen. This reader consumes every journal row,
keeps asynchronous events distinct from replies, and binds each saved snapshot
to one stopped interval. It performs no QEMU or native execution.
"""
from __future__ import annotations

import json
import re


def require(value, message):
    if not value:
        raise ValueError(message)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'Repeated JSON member: ' + key)
            result[key] = value
        return result

    def constant(value):
        raise ValueError('Nonfinite JSON value: ' + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def integer(value, minimum=0):
    return type(value) is int and value >= minimum


def monitor_command(command):
    """Return an exact monitor operation; prefixes and command suffixes fail."""
    require(type(command) is str, 'Monitor command must be text')
    if command in ('info registers', 'info pic'):
        return command, None
    match = re.fullmatch(r'xp /([1-9][0-9]*)gx 0x([0-9a-f]+)', command)
    if match:
        count, address = int(match[1]), int(match[2], 16)
        require(count <= (1 << 64) // 8 and address + 8 * count <= 1 << 64,
                'Physical read extent wraps')
        return 'xp', (address, count)
    match = re.fullmatch(r'pmemsave 0x([0-9a-f]+) ([1-9][0-9]*) "([^"\\\x00-\x1f\x7f]+)"', command)
    if match:
        address, count, path = int(match[1], 16), int(match[2]), match[3]
        require(address + count <= 1 << 64 and path.startswith('/'),
                'Physical dump extent or pathname differs')
        return 'pmemsave', (address, count, path)
    raise ValueError('Unaccounted monitor command: ' + repr(command))


def physical_words(command, text):
    operation, extent = monitor_command(command)
    require(operation == 'xp' and type(text) is str, 'Expected physical read')
    address, count = extent
    words = []
    for line in text.splitlines():
        match = re.fullmatch(r'([0-9a-fA-F]+):((?:\s+0x[0-9a-fA-F]{1,16})+)\s*', line)
        require(match is not None, 'Malformed physical read response')
        require(int(match[1], 16) == address + 8 * len(words),
                'Physical read response address differs')
        words.extend(int(word, 16) for word in re.findall(r'0x([0-9a-fA-F]+)', match[2]))
    require(len(words) == count, 'Physical read response count differs')
    return words


def read_journal(raw, started_ns, finished_ns):
    """Accept only complete successful sessions emitted by support.QMP."""
    require(integer(started_ns) and integer(finished_ns) and started_ns < finished_ns,
            'Invalid machine time interval')
    if isinstance(raw, bytes):
        raw = raw.decode('utf-8')
    require(type(raw) is str and raw.endswith('\n'), 'Incomplete QMP journal')
    lines = raw.splitlines()
    require(bool(lines), 'Empty QMP journal')
    transactions, events = [], []
    pending = None
    sequence, paused_epoch, epoch = 0, None, 0
    previous_ns = started_ns
    closed = False
    control_events = {'STOP': [], 'RESUME': [], 'SHUTDOWN': []}
    for ordinal, line in enumerate(lines):
        row = strict_json(line)
        require(type(row) is dict and set(row) == {'kind', 'monotonic_ns', 'value'},
                'Malformed QMP journal envelope')
        when, value, kind = row['monotonic_ns'], row['value'], row['kind']
        require(integer(when) and previous_ns <= when <= finished_ns,
                'QMP journal timestamp is outside ordered machine lifetime')
        previous_ns = when
        require(type(value) is dict and not closed, 'Invalid QMP message or message after quit')
        if ordinal == 0:
            require(kind == 'greeting' and set(value) == {'QMP'}, 'Missing unique QMP greeting')
            qmp = value['QMP']
            require(type(qmp) is dict and set(qmp) == {'version', 'capabilities'},
                    'Malformed QMP greeting')
            version, capabilities = qmp['version'], qmp['capabilities']
            require(type(version) is dict and set(version) == {'qemu', 'package'} and
                    type(version['package']) is str, 'Malformed QMP version')
            require(type(version['qemu']) is dict and set(version['qemu']) == {'major', 'minor', 'micro'} and
                    all(integer(number) for number in version['qemu'].values()), 'Malformed QMP version numbers')
            require(type(capabilities) is list and all(type(item) is str for item in capabilities) and
                    len(capabilities) == len(set(capabilities)), 'Malformed QMP capabilities')
            continue
        require(kind in ('request', 'response'), 'Unexpected QMP journal row kind')
        if kind == 'request':
            require(pending is None, 'Overlapping synchronous QMP requests')
            require(integer(value.get('id'), 1) and value['id'] == sequence + 1,
                    'QMP request ID is not the next integer')
            operation = value.get('execute')
            require(operation in ('qmp_capabilities', 'query-status', 'stop', 'cont', 'quit',
                                  'human-monitor-command'), 'Unaccounted QMP operation')
            require((operation == 'qmp_capabilities') == (sequence == 0),
                    'QMP capabilities are not negotiated exactly once at start')
            if operation == 'human-monitor-command':
                require(set(value) == {'execute', 'id', 'arguments'} and
                        type(value['arguments']) is dict and set(value['arguments']) == {'command-line'},
                        'Malformed human-monitor request')
                monitor_command(value['arguments']['command-line'])
            else:
                require(set(value) == {'execute', 'id'}, 'Unexpected QMP command arguments')
            if operation == 'stop':
                require(paused_epoch is None, 'Repeated stop without resume')
            if operation == 'cont':
                require(paused_epoch is not None, 'Resume without a completed stop')
            pending = dict(request=value, request_ns=when, paused_epoch=paused_epoch)
            sequence += 1
            if operation in ('stop', 'cont', 'quit'):
                control_events[{'stop': 'STOP', 'cont': 'RESUME', 'quit': 'SHUTDOWN'}[operation]].append(sequence)
            continue
        if 'event' in value:
            require(set(value) <= {'event', 'data', 'timestamp'} and
                    type(value['event']) is str and bool(value['event']),
                    'Ambiguous QMP event/response')
            require('data' not in value or type(value['data']) is dict, 'Malformed QMP event data')
            if 'timestamp' in value:
                stamp = value['timestamp']
                require(type(stamp) is dict and set(stamp) == {'seconds', 'microseconds'} and
                        integer(stamp['seconds']) and integer(stamp['microseconds']) and
                        stamp['microseconds'] < 1000000, 'Malformed QMP event timestamp')
            name = value['event']
            if name in control_events:
                require(bool(control_events[name]), 'Unsolicited or duplicate QMP control event')
                operation = pending['request']['execute'] if pending is not None else None
                require((name == 'STOP' and (paused_epoch is not None or operation == 'stop')) or
                        (name == 'RESUME' and (paused_epoch is None or operation == 'cont')) or
                        (name == 'SHUTDOWN' and operation == 'quit'),
                        'QMP event contradicts the stopped observation interval')
                control_events[name].pop(0)
            events.append(dict(value=value, monotonic_ns=when))
            continue
        require(set(value) == {'id', 'return'}, 'QMP error or malformed response')
        require(pending is not None and integer(value['id'], 1) and value['id'] == pending['request']['id'],
                'Duplicate, unmatched or out-of-order QMP response')
        operation, result = pending['request']['execute'], value['return']
        if operation == 'human-monitor-command':
            require(type(result) is str, 'Monitor response must be text')
            command = pending['request']['arguments']['command-line']
            kind, _ = monitor_command(command)
            if kind == 'xp':
                physical_words(command, result)
            elif kind == 'pmemsave':
                require(result == '', 'Physical dump returned a monitor error')
        elif operation == 'query-status':
            require(type(result) is dict and {'running', 'status'} <= set(result) <= {'running', 'singlestep', 'status'} and
                    type(result['running']) is bool and
                    ('singlestep' not in result or type(result['singlestep']) is bool) and
                    type(result['status']) is str, 'Malformed QMP status response')
            require(result['running'] is (paused_epoch is None), 'QMP running state contradicts stop/resume')
        else:
            require(type(result) is dict and not result, 'Unexpected QMP command result')
        pending.update(response=result, response_ns=when)
        transactions.append(pending)
        pending = None
        if operation == 'stop':
            epoch += 1
            paused_epoch = epoch
        elif operation == 'cont':
            paused_epoch = None
        elif operation == 'quit':
            closed = True
    require(pending is None and closed and transactions and
            transactions[-1]['request']['execute'] == 'quit', 'Incomplete QMP session')
    return dict(transactions=transactions, events=events)


def dump_command(row):
    require(integer(row['address']) and integer(row['bytes'], 1) and
            type(row['file']['path']) is str, 'Malformed saved dump')
    command = 'pmemsave 0x%x %d "%s"' % (row['address'], row['bytes'], row['file']['path'])
    monitor_command(command)
    require(row['monitor_response'] == '', 'Saved dump retains a monitor error')
    return command


def bind_observations(journal, snapshots, *, prediction_dumps=(), allowed_physical_reads=()):
    """Bind exact dump inventory and CPU/PIC reads to their stopped interval."""
    transactions = journal['transactions']
    require(bool(snapshots), 'Missing saved snapshots')
    allowed = set(allowed_physical_reads)
    for command in allowed:
        require(monitor_command(command)[0] == 'xp', 'Invalid polling read declaration')
    consumed, epochs, paths = set(), set(), set()

    def match_dump(row):
        command = dump_command(row)
        hits = [item for item in transactions if item['request'].get('arguments', {}).get('command-line') == command]
        require(len(hits) == 1, 'Missing or repeated physical dump command')
        item = hits[0]
        require(item['response'] == row['monitor_response'], 'Physical dump response differs')
        require(row['file']['path'] not in paths, 'Repeated physical dump destination')
        paths.add(row['file']['path'])
        consumed.add(item['request']['id'])
        return item

    for row in prediction_dumps:
        item = match_dump(row)
        require(item['paused_epoch'] is None, 'Loader prediction was not observed while running')
    previous_time, previous_epoch = -1, 0
    for snapshot in snapshots:
        when = snapshot['stopped_monotonic_ns']
        require(integer(when) and when > previous_time and snapshot['dumps'],
                'Saved snapshot order or dump inventory differs')
        dumps = [match_dump(row) for row in snapshot['dumps']]
        chosen = dumps[0]['paused_epoch']
        require(chosen is not None and chosen not in epochs and chosen > previous_epoch and
                all(item['paused_epoch'] == chosen and item['request_ns'] >= when for item in dumps),
                'Saved dumps cross a running or different stop interval')
        members = [item for item in transactions if item['paused_epoch'] == chosen]
        cpu = [item for item in members if item['request'].get('arguments', {}).get('command-line') == 'info registers']
        pic = [item for item in members if item['request'].get('arguments', {}).get('command-line') == 'info pic']
        status = [item for item in members if item['request']['execute'] == 'query-status']
        require(len(cpu) == len(pic) == len(status) == 1, 'Snapshot CPU/PIC/status inventory differs')
        cpu, pic, status = cpu[0], pic[0], status[0]
        require(cpu['response'] == snapshot['cpu_text'] and pic['response'] == snapshot['pic_text'],
                'Saved CPU/PIC bytes belong to another stopped interval')
        require(cpu['response_ns'] <= status['request_ns'] <= status['response_ns'] <= pic['request_ns'] and
                pic['response_ns'] <= when <= min(item['request_ns'] for item in dumps),
                'Saved snapshot observation order differs')
        require(status['response']['running'] is False and status['response']['status'] == 'paused',
                'Snapshot was not observed paused')
        consumed.update(item['request']['id'] for item in (cpu, pic, status))
        epochs.add(chosen)
        previous_time, previous_epoch = when, chosen
    for item in transactions:
        request = item['request']
        if request['id'] in consumed or request['execute'] in ('qmp_capabilities', 'stop', 'cont', 'quit'):
            continue
        require(request['execute'] == 'human-monitor-command', 'Unbound QMP status observation')
        command = request['arguments']['command-line']
        operation, _ = monitor_command(command)
        if operation == 'info registers':
            # A rejected stop may be resumed before an accepted snapshot.
            require(item['paused_epoch'] is not None and item['paused_epoch'] not in epochs and
                    any(other['paused_epoch'] == item['paused_epoch'] and other['request']['execute'] == 'cont'
                        and other['request_ns'] >= item['response_ns'] for other in transactions),
                    'Unbound CPU observation outside a resumed retry')
        else:
            require(operation == 'xp' and command in allowed, 'Unbound monitor operation')
    return dict(strict_qmp_protocol=True, ordered_snapshot_binding=True,
                qmp_requests=len(transactions), qmp_events=len(journal['events']),
                bound_saved_snapshots=len(snapshots), bound_physical_dump_commands=len(paths))
