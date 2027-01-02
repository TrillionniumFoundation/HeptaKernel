#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw QMP/RSP custody for the isolated directory327 CPL3 fixture.

Only the exact fixed command schedule is admitted. Replay has no process,
socket, native-library or guest operation. Hash/inventory validation belongs
to the surrounding driver; semantic mutation controls enter replay directly.
"""
from __future__ import annotations
import copy
import json
import math
from pathlib import Path
import re
import socket
import struct
import time

SCHEMA = 'heptakernel.directory327-fd-cpl3-transport.v1'
MEMORY_BYTES = 0x768000
RAW_FRAME_BYTES = 160
CALLBACK_PREFIX = bytes.fromhex('535541544155415641574883ec08')
STOP_CODE = bytes.fromhex('faf4ebfc')
PHASES = ('startup', 'original-run', 'initial-snapshot', 'directory-run',
          'final-snapshot', 'quit')


def json_value(value):
    """Lossless JSON-domain normalization; reject ambiguous key collisions."""
    if value is None or type(value) in (bool, int, str):
        return value
    if type(value) is float:
        assert math.isfinite(value), 'nonfinite report value'
        return value
    if type(value) in (tuple, list):
        return [json_value(item) for item in value]
    assert type(value) is dict, ('non-JSON report value', type(value).__name__)
    result = {}
    for key, item in value.items():
        assert type(key) in (str, int), ('non-JSON report key', type(key).__name__)
        name = str(key)
        assert name not in result, ('JSON key collision', name)
        result[name] = json_value(item)
    return result


def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result, ('duplicate wire key', key)
        result[key] = value
    return result


def decode_json(raw):
    assert isinstance(raw, bytes) and raw.endswith(b'\n') and b'\n' not in raw[:-1]
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(AssertionError(value)))


def canonical_argv(launcher, image, machine, run):
    assert machine in ('pc', 'q35')
    run = Path(run)
    debug, trace, gdb = (run / name for name in ('debugcon.log', 'trace.bin', 'gdb.sock'))
    assert len(str(gdb).encode()) < 104
    assert not any(',' in str(path) for path in (debug, trace, gdb))
    return [str(launcher), '-machine', machine, '-accel', 'tcg', '-cpu', 'qemu64',
        '-smp', '1', '-m', '128M', '-display', 'none', '-serial', 'none',
        '-monitor', 'none', '-no-reboot', '-no-shutdown', '-qmp', 'stdio',
        '-S', '-gdb', 'unix:' + str(gdb) + ',server=on,wait=off',
        '-chardev', 'file,id=debug,path=' + str(debug),
        '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
        '-chardev', 'file,id=directorytrace,path=' + str(trace),
        '-device', 'isa-debugcon,iobase=0xea,chardev=directorytrace',
        '-kernel', str(image)]


def packet(body):
    if isinstance(body, str):
        body = body.encode('ascii')
    assert body and not any(value in body for value in (b'$', b'#', b'}', b'*'))
    return b'$' + body + b'#' + format(sum(body) % 256, '02x').encode('ascii')


def packet_body(raw):
    assert raw.startswith(b'$') and len(raw) >= 5 and raw[-3:-2] == b'#'
    body, check = raw[1:-3], raw[-2:]
    assert re.fullmatch(b'[0-9a-fA-F]{2}', check)
    assert int(check, 16) == sum(body) % 256, 'RSP packet checksum'
    assert packet(body).lower()[-2:] == check.lower()
    return body.decode('ascii')


def stop_reply(value):
    assert value in ('T05thread:01;', 'S05'), ('exact single-CPU breakpoint stop', value)
    return value


class Recorder:
    def __init__(self, path):
        self.path = Path(path)
        self.stream = self.path.open('xb')
        self.sequence = 0

    def put(self, kind, raw):
        assert type(raw) is bytes
        row = dict(seq=self.sequence, kind=kind, raw_hex=raw.hex())
        self.stream.write((json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode())
        self.stream.flush()
        self.sequence += 1

    def mark(self, name):
        assert name in PHASES
        self.put('phase', name.encode('ascii'))

    def close(self):
        self.stream.close()


class QMP:
    def __init__(self, reader, stream, recorder):
        self.reader, self.stream, self.recorder = reader, stream, recorder
        self.identifier = 0
        greeting = self.read()
        assert set(greeting) == {'QMP'}, greeting

    def read(self):
        raw = self.reader.readline()
        assert raw, 'QMP disconnected'
        self.recorder.put('qmp-rx', raw)
        return decode_json(raw)

    def command(self, command, arguments=None):
        self.identifier += 1
        request = dict(execute=command, id=self.identifier)
        if arguments is not None:
            request['arguments'] = arguments
        raw = (json.dumps(request, sort_keys=True, separators=(',', ':')) + '\n').encode()
        self.stream.write(raw)
        self.stream.flush()
        self.recorder.put('qmp-tx', raw)
        while True:
            value = self.read()
            if 'event' in value:
                continue
            assert set(value) == {'return', 'id'} and type(value['id']) is int
            assert value['id'] == self.identifier, ('QMP response id', value)
            return value['return']

    def finish(self):
        while True:
            raw = self.reader.readline()
            if not raw:
                self.recorder.put('qmp-eof', b'')
                return
            self.recorder.put('qmp-rx', raw)
            value = decode_json(raw)
            assert 'event' in value, ('unexpected trailing QMP response', value)


class RSP:
    """Exact hardware breakpoints/continue only; no memory/register writes."""
    def __init__(self, path, recorder):
        self.recorder = recorder
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(600)
        deadline = time.monotonic() + 20
        while True:
            try:
                self.socket.connect(str(path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                assert time.monotonic() < deadline
                time.sleep(.03)
        self.commands = []

    def byte(self):
        value = self.socket.recv(1)
        assert value, 'RSP disconnected'
        return value

    def receive(self):
        raw = bytearray(self.byte())
        assert raw == b'$'
        while True:
            value = self.byte()
            raw.extend(value)
            if value == b'#':
                break
            assert len(raw) < 4096
        raw.extend(self.byte() + self.byte())
        raw = bytes(raw)
        self.recorder.put('rsp-rx-packet', raw)
        body = packet_body(raw)
        self.socket.sendall(b'+')
        self.recorder.put('rsp-tx-ack', b'+')
        return body

    def command(self, value, reply=True):
        assert value == 'c' or re.fullmatch(r'[Zz]1,[0-9a-f]+,1', value)
        raw = packet(value)
        self.socket.sendall(raw)
        self.recorder.put('rsp-tx-packet', raw)
        self.commands.append(value)
        ack = self.byte()
        self.recorder.put('rsp-rx-ack', ack)
        assert ack == b'+'
        return self.receive() if reply else None

    def finish(self):
        raw = self.socket.recv(1)
        self.recorder.put('rsp-eof', raw)
        assert raw == b'', 'unexpected trailing RSP bytes'

    def close(self):
        self.socket.close()


def frame_addresses(memory, symbols):
    assert len(memory) == MEMORY_BYTES
    result = {}
    for task in (0, 1):
        for role in range(6):
            at = symbols['pair'] + (33024 if task else 16640) + 128 + role * 8
            value = struct.unpack_from('<Q', memory, at)[0]
            assert value % 4096 == 0 and 0xc01000 <= value <= 0x4000000 - 4096
            result[f'{task}-{role}'] = value
    assert len(set(result.values())) == 12
    return result


def code_contract(symbols, text_address, text):
    def at(name, size):
        offset = symbols[name] - text_address
        assert 0 <= offset <= len(text) - size
        return text[offset:offset + size]
    assert at('directory_capture_callback', len(CALLBACK_PREFIX)) == CALLBACK_PREFIX
    assert at('directory_cpl3_stopped', 4) == STOP_CODE
    assert at('directory_callback_return', 3) == bytes.fromhex('4885c0')
    # Source assembly pushes six callee-saved registers, subtracts 8 for
    # call alignment, and is itself reached by one native call return word.
    # This relation is taken from complete linked bytes, not a C frame size.
    callback_delta = 8 * (6 + 1) + CALLBACK_PREFIX[-1]
    return dict(callback_prefix=CALLBACK_PREFIX.hex(), stop_code=STOP_CODE.hex(),
        callback_saved_bytes=callback_delta, raw_frame_bytes=RAW_FRAME_BYTES)


def registers(text):
    assert type(text) is str and text.count('CPU#0') == 1 and 'CPU#1' not in text
    wanted = ('RAX', 'RSP', 'R12', 'RIP', 'RFL', 'CPL', 'II', 'A20',
              'SMM', 'HLT', 'CR0', 'CR2', 'CR3', 'CR4', 'EFER')
    result = {}
    for name in wanted:
        found = re.findall(r'(?<![A-Za-z0-9_])' + name + r'\s*=([0-9a-fA-F]+)\b', text)
        assert len(found) == 1, ('register field', name)
        result[name] = int(found[0], 16)
    for name in ('CS', 'SS'):
        found = re.findall(r'^' + name + r'\s*=([0-9a-fA-F]{4})\s', text, re.MULTILINE)
        assert len(found) == 1
        result[name] = int(found[0], 16)
    return result


def check_registers(text, phase, symbols, contract):
    value = registers(text)
    assert (value['CR0'], value['CR4'], value['CR3']) == (
        0x80010011, 0x20, symbols['images'] + 28672)
    assert (value['CPL'], value['II'], value['A20'], value['SMM'], value['HLT']) == (0, 0, 1, 0, 0)
    assert value['RFL'] & 0x600 == 0 and value['RFL'] & 2
    assert value['SS'] == 16
    if phase == 'initial':
        assert value['RIP'] == symbols['guest_return'] and value['CS'] == 24
        assert value['EFER'] == 0xd00
    else:
        assert phase == 'final'
        assert value['RIP'] == symbols['directory_cpl3_stopped']
        assert value['CS'] == 8 and value['EFER'] == 0xd01 and value['RAX'] == 0
        assert value['RFL'] == 0x46
        assert value['R12'] == symbols['directory_stack_top'] - RAW_FRAME_BYTES
        assert value['RSP'] == value['R12'] - contract['callback_saved_bytes']
        assert symbols['directory_stack_bottom'] <= value['RSP'] < symbols['directory_stack_top']
    return value


def read_records(raw):
    if not isinstance(raw, bytes):
        raw = Path(raw).read_bytes()
    assert raw and raw.endswith(b'\n')
    records = []
    for index, line in enumerate(raw.splitlines(keepends=True)):
        value = decode_json(line)
        assert set(value) == {'seq', 'kind', 'raw_hex'} and type(value['seq']) is int
        assert value['seq'] == index and type(value['kind']) is str
        assert re.fullmatch(r'(?:[0-9a-f]{2})*', value['raw_hex'])
        records.append(value)
    return records


class Replay:
    def __init__(self, records):
        self.records, self.index, self.identifier = records, 0, 0
        self.events, self.commands, self.responses = [], [], []

    def take(self, kind):
        assert self.index < len(self.records), ('missing transport record', kind)
        value = self.records[self.index]
        assert value['kind'] == kind, ('transport ordering', self.index, kind, value['kind'])
        self.index += 1
        return bytes.fromhex(value['raw_hex'])

    def mark(self, name):
        assert self.take('phase') == name.encode('ascii')

    def event(self, value):
        assert set(value) <= {'event', 'timestamp', 'data'} and {'event', 'timestamp'} <= set(value)
        stamp = value['timestamp']
        assert set(stamp) == {'seconds', 'microseconds'}
        assert type(stamp['seconds']) is int and stamp['seconds'] >= 0
        assert type(stamp['microseconds']) is int and 0 <= stamp['microseconds'] < 1000000
        name = value['event']
        assert name in ('RESUME', 'STOP', 'SHUTDOWN')
        if name == 'SHUTDOWN':
            assert value.get('data') == {'guest': False, 'reason': 'host-qmp-quit'}
        else:
            assert value.get('data', {}) == {}
        self.events.append(name)

    def qmp(self, command, arguments=None):
        self.identifier += 1
        expected = dict(execute=command, id=self.identifier)
        if arguments is not None:
            expected['arguments'] = arguments
        request = decode_json(self.take('qmp-tx'))
        assert type(request.get('id')) is int
        assert request == expected, ('fixed QMP request', expected)
        while True:
            value = decode_json(self.take('qmp-rx'))
            if 'event' in value:
                self.event(value)
                continue
            assert set(value) == {'return', 'id'} and type(value['id']) is int
            assert value['id'] == self.identifier, 'QMP reply id/order'
            return value['return']

    def rsp(self, command, response):
        assert packet_body(self.take('rsp-tx-packet')) == command
        self.commands.append(command)
        assert self.take('rsp-rx-ack') == b'+'
        body = packet_body(self.take('rsp-rx-packet'))
        assert self.take('rsp-tx-ack') == b'+'
        if response == 'stop':
            stop_reply(body)
        else:
            assert body == response
        self.responses.append(body)
        return body

    def status(self, expected):
        value = self.qmp('query-status')
        assert type(value.get('running')) is bool
        assert value == {'running': False, 'status': expected}


def validate(row, transcript, *, symbols, text_address, text_bytes, launcher, image, output):
    """Validate semantics from raw bytes; intentionally no outer file-hash gate."""
    run = Path(output) / row['machine']
    assert row['argv'] == canonical_argv(launcher, image, row['machine'], run)
    contract = code_contract(symbols, text_address, text_bytes)
    records = read_records(transcript)
    replay = Replay(records)
    replay.mark('startup')
    greeting = decode_json(replay.take('qmp-rx'))
    assert set(greeting) == {'QMP'}
    greeting = greeting['QMP']
    assert set(greeting) == {'version', 'capabilities'}
    assert greeting['version']['qemu'] == {'major': 10, 'minor': 0, 'micro': 13}
    assert set(greeting['version']) == {'qemu', 'package'} and type(greeting['version']['package']) is str
    assert type(greeting['capabilities']) is list
    assert len(greeting['capabilities']) == len(set(greeting['capabilities']))
    assert set(greeting['capabilities']) <= {'oob'}
    assert replay.qmp('qmp_capabilities') == {}
    replay.status('prelaunch')
    boundary, final = symbols['guest_return'], symbols['directory_cpl3_stopped']
    replay.mark('original-run')
    replay.rsp(f'Z1,{boundary:x},1', 'OK')
    first_stop = replay.rsp('c', 'stop')
    assert row['phase_stop_reply'] == first_stop
    initial_memory = Path(row['initial']['memory']['path']).read_bytes()
    final_memory = Path(row['final']['memory']['path']).read_bytes()
    addresses = frame_addresses(initial_memory, symbols)
    assert frame_addresses(final_memory, symbols) == addresses
    states = {}

    def capture(phase):
        observed = row[phase]
        assert observed['memory']['path'] == str(run / (phase + '-physical.bin'))
        assert observed['memory']['bytes'] == MEMORY_BYTES
        assert set(observed['frames']) == set(addresses)
        replay.status('debug')
        register_text = replay.qmp('human-monitor-command', {'command-line': 'info registers'})
        assert type(register_text) is str and register_text == observed['registers']
        states[phase] = check_registers(register_text, phase, symbols, contract)
        line = f'pmemsave 0 0x768000 "{run / (phase + "-physical.bin")}"'
        assert replay.qmp('human-monitor-command', {'command-line': line}) == ''
        for name, address in addresses.items():
            saved = observed['frames'][name]
            target = run / (phase + '-frame-' + name + '.bin')
            assert saved['path'] == str(target) and saved['bytes'] == 4096
            assert target.stat().st_size == 4096
            line = f'pmemsave {address:#x} 0x1000 "{target}"'
            assert replay.qmp('human-monitor-command', {'command-line': line}) == ''

    replay.mark('initial-snapshot')
    capture('initial')
    replay.mark('directory-run')
    replay.rsp(f'z1,{boundary:x},1', 'OK')
    replay.rsp(f'Z1,{final:x},1', 'OK')
    last_stop = replay.rsp('c', 'stop')
    assert row['final_stop_reply'] == last_stop
    replay.rsp(f'z1,{final:x},1', 'OK')
    replay.mark('final-snapshot')
    capture('final')
    replay.mark('quit')
    assert replay.qmp('quit') == {}
    while replay.index < len(records) and records[replay.index]['kind'] == 'qmp-rx':
        replay.event(decode_json(replay.take('qmp-rx')))
    assert replay.take('qmp-eof') == b''
    assert replay.take('rsp-eof') == b''
    assert replay.index == len(records), 'unconsumed transport records'
    assert replay.events == ['RESUME', 'STOP', 'RESUME', 'STOP', 'SHUTDOWN']
    assert row['gdb_commands'] == replay.commands
    assert replay.identifier == 33
    return dict(schema=SCHEMA, status='PASS', records=len(records), qmp_commands=replay.identifier,
        qmp_event_order=replay.events, gdb_commands=replay.commands, first_stop=first_stop,
        final_stop=last_stop, registers=states, linked_callback_contract=contract,
        complete_raw_qmp=True, complete_raw_rsp=True, guest_memory_writes=0,
        guest_register_writes=0, stop_boundary='before source cli/hlt')


def encoded(records):
    return b''.join((json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
                    for value in records)


def mutation_controls(row, transcript, **context):
    """Change saved semantics, bypassing outer hashes, then run real replay."""
    raw = transcript if isinstance(transcript, bytes) else Path(transcript).read_bytes()
    validate(row, raw, **context)
    records = read_records(raw)
    results = []

    def reject(name, alter):
        changed_row, changed = copy.deepcopy(row), copy.deepcopy(records)
        alter(changed_row, changed)
        try:
            validate(changed_row, encoded(changed), **context)
        except (AssertionError, ValueError, IndexError, KeyError, struct.error):
            results.append(dict(name=name, status='DETECTED', semantic_replay=True,
                                outer_hash_gate_used=False, new_guest_executions=0))
        else:
            raise AssertionError(('transport mutation accepted', name))

    def qmp_index(values, direction, predicate):
        found = [i for i, item in enumerate(values) if item['kind'] == direction
                 and predicate(decode_json(bytes.fromhex(item['raw_hex'])))]
        assert found
        return found[0]

    def change_json(values, index, alter):
        value = decode_json(bytes.fromhex(values[index]['raw_hex']))
        alter(value)
        values[index]['raw_hex'] = (json.dumps(value, sort_keys=True) + '\n').encode().hex()

    def change_rsp(values, index, body):
        values[index]['raw_hex'] = packet(body).hex()

    def argv_change(r, values):
        r['argv'][r['argv'].index('-m') + 1] = '256M'
    reject('changed-guest-argv', argv_change)

    def qmp_request_order(r, values):
        index = qmp_index(values, 'qmp-tx', lambda v: v['execute'] == 'query-status')
        change_json(values, index, lambda v: v.update(id=v['id'] + 1))
    reject('qmp-request-order', qmp_request_order)

    def qmp_command_order(r, values):
        index = qmp_index(values, 'qmp-tx', lambda v: v['execute'] == 'query-status')
        change_json(values, index, lambda v: v.update(execute='query-version'))
    reject('qmp-command-order-preserving-id', qmp_command_order)

    def qmp_response_id(r, values):
        index = qmp_index(values, 'qmp-rx', lambda v: 'return' in v and v['id'] == 2)
        change_json(values, index, lambda v: v.update(id=1))
    reject('qmp-response-id', qmp_response_id)

    def qmp_dump_address(r, values):
        index = qmp_index(values, 'qmp-tx', lambda v: v.get('arguments', {}).get('command-line', '').startswith('pmemsave 0 '))
        change_json(values, index, lambda v: v['arguments'].update(
            {'command-line': v['arguments']['command-line'].replace('pmemsave 0 ', 'pmemsave 4096 ', 1)}))
    reject('qmp-physical-dump-address', qmp_dump_address)

    def qmp_dump_response(r, values):
        index = qmp_index(values, 'qmp-rx', lambda v: v.get('return') == '')
        change_json(values, index, lambda v: v.update({'return': 'unreported dump failure'}))
    reject('qmp-dump-response', qmp_dump_response)

    def qmp_event_order(r, values):
        index = qmp_index(values, 'qmp-rx', lambda v: v.get('event') == 'RESUME')
        change_json(values, index, lambda v: v.update(event='STOP'))
    reject('qmp-async-event-order', qmp_event_order)

    def rsp_stop(r, values):
        index = next(i for i, v in enumerate(values) if v['kind'] == 'rsp-rx-packet'
                     and packet_body(bytes.fromhex(v['raw_hex'])) in ('T05thread:01;', 'S05'))
        change_rsp(values, index, 'T06thread:01;')
        r['phase_stop_reply'] = 'T06thread:01;'
    reject('gdb-stop-reason-with-valid-checksum', rsp_stop)

    def rsp_checksum(r, values):
        index = next(i for i, v in enumerate(values) if v['kind'] == 'rsp-rx-packet')
        data = bytearray.fromhex(values[index]['raw_hex'])
        data[-1] = ord('0') if data[-1] != ord('0') else ord('1')
        values[index]['raw_hex'] = data.hex()
    reject('gdb-packet-checksum', rsp_checksum)

    def rsp_ack(r, values):
        index = next(i for i, v in enumerate(values) if v['kind'] == 'rsp-rx-ack')
        values[index]['raw_hex'] = b'-'.hex()
    reject('gdb-negative-ack', rsp_ack)

    def final_register(r, values, register, replacement):
        old = r['final']['registers']
        changed, count = re.subn(r'(?<![A-Za-z0-9_])(' + register + r'\s*=)[0-9a-fA-F]+\b',
                               lambda match: match[1] + replacement, old)
        assert count == 1 and old != changed
        index = qmp_index(values, 'qmp-rx', lambda v: v.get('return') == old)
        change_json(values, index, lambda v: v.update({'return': changed}))
        r['final']['registers'] = changed
    reject('final-cr3-consistent-with-raw-response',
           lambda r, values: final_register(r, values, 'CR3', format(context['symbols']['images'], '016x')))
    reject('final-rip-consistent-with-raw-response',
           lambda r, values: final_register(r, values, 'RIP', format(context['symbols']['directory_cpl3_stopped'] + 1, '016x')))
    reject('final-if-consistent-with-raw-response',
           lambda r, values: final_register(r, values, 'RFL', '00000246'))
    return results
