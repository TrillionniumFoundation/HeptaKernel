#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real native dirent64 batch calls, Linux byte comparisons and saved replay."""
from __future__ import annotations
import argparse
import base64
import ctypes as C
import json
import lzma
import os
from pathlib import Path
import platform
import random
import shutil
import struct
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('dirent64 verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import linux_dirent64_batch_support as native

MASK = (1 << 64) - 1
SLOT = 4128
NATIVE_SCHEMA = 'heptakernel.native-linux-dirent64-batch-runtime.v1'

def encoded(raw):
    return base64.b64encode(raw).decode('ascii')

def decoded(text):
    return base64.b64decode(text, validate=True)

def poison(length, salt=165):
    return bytes((salt + i * 37) & 255 for i in range(length))

def entry(name, inode=0xFEDCBA9876543210, cookie=0x8123456789ABCDEF,
          flags=0x1008, declared_length=None):
    assert len(name) <= 4096
    raw = bytearray(b'\x6d' * SLOT)
    struct.pack_into('<QQII', raw, 0, inode, cookie,
                     len(name) if declared_length is None else declared_length, flags)
    raw[32:32 + len(name)] = name
    return bytes(raw)

def request(count, cursor=0, cookie=0, capacity=0):
    return struct.pack('<QQQQ', count, cursor, cookie, capacity)

def oracle(snapshot, state, before):
    """Independent struct-based ABI oracle, preserving every unassigned byte."""
    if len(state) != 32:
        return (-22) & MASK, state, before
    count, cursor, cookie, capacity = struct.unpack('<QQQQ', state)
    if count > 64 or cursor > count or capacity > 0x7fffffff or capacity > len(before):
        return (-22) & MASK, state, before
    if len(snapshot) != count * SLOT:
        return (-22) & MASK, state, before
    after = bytearray(before)
    records = []
    result = 0
    for index in range(cursor, count):
        at = index * SLOT
        inode, next_cookie, length, dtype = struct.unpack_from('<QQII', snapshot, at)
        if not 0 < length < 4096:
            result = -5
            break
        name = snapshot[at + 32:at + 32 + length]
        if b'/' in name:
            result = -5
            break
        record_length = ((19 + len(name) + 1 + 7) // 8) * 8
        used = sum(row[0] for row in records)
        if used + record_length > capacity:
            result = -22
            break
        record = struct.pack('<QQHB', inode, next_cookie, record_length, dtype & 15) + name + b'\0'
        after[used:used + len(record)] = record
        records.append((record_length, index + 1, next_cookie))
    if not records:
        return result & MASK, state, before
    updated = bytearray(state)
    struct.pack_into('<QQ', updated, 8, records[-1][1], records[-1][2])
    return sum(row[0] for row in records), bytes(updated), bytes(after)

def model_cases():
    for length in (1, 2, 3, 4, 5, 7, 8, 9, 12, 15, 16, 17, 31, 63, 127, 255, 4094, 4095):
        name = bytes((65 + i % 26) for i in range(length))
        size = ((19 + length + 1 + 7) // 8) * 8
        for capacity in sorted({0, 1, 7, 19, 23, size - 1, size, size + 1, size + 8}):
            yield f'length-{length}-capacity-{capacity}', entry(name), request(1, cookie=0xFACE0123456789AB, capacity=capacity), poison(capacity + 17), None
    for flags in (0, 1, 2, 4, 6, 8, 10, 12, 14, 15, 16, 255, 0x1008, 0xFFFFFFFF):
        yield f'type-flags-{flags}', entry(b'types', flags=flags), request(1, capacity=64), poison(80), None
    for inode in (0, 1, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, MASK):
        for cookie in (0, 1, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, MASK):
            yield f'wide-{inode}-{cookie}', entry(b'wide', inode=inode, cookie=cookie), request(1, capacity=64), poison(96), None
    invalid_names = [(b'', 0), (b'/', 1), (b'a/b', 3), (b'a\0/b', 4), (b'/start', 6),
                     (b'end/', 4), (b'a' * 4096, 4096), (b'', 0xFFFFFFFF)]
    for i, (name, declared) in enumerate(invalid_names):
        bad = entry(name, declared_length=declared)
        for capacity in (0, 23, 32, 64, 8192):
            yield f'bad-name-{i}-first-{capacity}', bad, request(1, capacity=capacity), poison(capacity + 3), None
            rows = entry(b'first', cookie=MASK) + bad + entry(b'last', cookie=1)
            yield f'bad-name-{i}-prefix-{capacity}', rows, request(3, capacity=capacity), poison(capacity + 3), None
        yield f'skip-bad-prior-{i}', bad + entry(b'ok', cookie=7), request(2, cursor=1, cookie=77, capacity=64), poison(64), None
    for name in (b'\0', b'a\0b', b'\0tail', b'head\0', bytes([255, 254, 128])):
        yield 'raw-name-' + name.hex(), entry(name), request(1, capacity=64), poison(65), None
    for length in (0, 1, 8, 16, 24, 31, 33, 64):
        yield f'bad-request-size-{length}', entry(b'ok'), poison(length), poison(64), None
    for count, cursor, capacity in ((65, 0, 1), (MASK, 0, 0), (1, 2, 1), (1, MASK, 1),
                                    (1, 0, 65), (1, 0, 0x80000000), (1, 0, MASK)):
        yield f'bad-fields-{count}-{cursor}-{capacity}', entry(b'ok'), request(count, cursor, 123, capacity), poison(64), None
    for raw in (b'', entry(b'ok')[:-1], entry(b'ok') + b'X'):
        yield f'bad-snapshot-size-{len(raw)}', raw, request(1, capacity=64), poison(64), None
    yield 'zero-output-view-shape-refusal', entry(b'ok'), request(1, capacity=1), b'', None
    rows = entry(b'first', cookie=MASK) + entry(b'X' * 255, cookie=0) + entry(b'last', cookie=1)
    for capacity in (31, 32, 33, 311, 312, 313, 343, 344):
        yield f'valid-prefix-space-{capacity}', rows, request(3, capacity=capacity), poison(capacity + 9), None
    for capacity in (0, 1, 31, 64):
        yield f'empty-{capacity}', b'', request(0, cookie=MASK, capacity=capacity), poison(capacity), None
        yield f'end-{capacity}', entry(b'ignored'), request(1, cursor=1, cookie=MASK, capacity=capacity), poison(capacity), None
    rows = b''.join(entry(bytes([65 + i % 26]) * 255, inode=(1 << 63) + i, cookie=63 - i, flags=i) for i in range(64))
    yield 'maximum-batch', rows, request(64, capacity=64 * 280), poison(64 * 280 + 29), None
    rows = b''.join(entry(b'Z' * 4095, inode=MASK - i, cookie=(1 << 63) + i,
                          flags=0x1000 | (i & 15)) for i in range(64))
    yield 'maximum-valid-name-batch', rows, request(64, capacity=263680), poison(263680 + 31), None
    rng = random.Random(0xD1E06420261222)
    for i in range(1000):
        count = rng.randrange(9)
        rows = []
        for j in range(count):
            length = rng.choice((0, 1, 2, 3, 5, 7, 8, 9, 15, 31, 63, 127, 255, 4095))
            name = bytes(rng.randrange(256) for _ in range(length))
            rows.append(entry(name, rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(32)))
        capacity = rng.randrange(1025)
        state = request(count, cursor=rng.randrange(count + 1), cookie=rng.getrandbits(64), capacity=capacity)
        yield f'random-{i:04d}', b''.join(rows), state, poison(capacity + rng.randrange(33), rng.randrange(256)), None

def parse_linux(raw, length):
    records = []
    at = 0
    while at < length:
        inode, cookie, reclen, dtype = struct.unpack_from('<QQHB', raw, at)
        assert reclen >= 24 and reclen % 8 == 0 and at + reclen <= length
        tail = raw[at + 19:at + reclen]
        assert b'\0' in tail
        name = tail.split(b'\0', 1)[0]
        assert name and b'/' not in name
        records.append(dict(inode=inode, cookie=cookie, reclen=reclen, dtype=dtype, name=encoded(name)))
        at += reclen
    assert at == length
    return records

def signed_cookie(value):
    return value if value < (1 << 63) else value - (1 << 64)

def linux_cases(directory, report):
    """A new private immutable directory; no assumptions about dot ordering."""
    assert sys.platform == 'linux' and platform.machine() == 'x86_64'
    system = C.CDLL(None, use_errno=True)
    system.syscall.restype = C.c_long
    journal = Path(directory) / 'host-linux-getdents64.jsonl.xz'
    report['host_linux_getdents64_calls'] = 0
    with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
        def call(fd, capacity, before, label):
            view = native.GuardedView(before, salt=197, guard_end=True)
            try:
                position_before = os.lseek(fd, 0, os.SEEK_CUR) & MASK
                C.set_errno(0)
                raw_result = int(system.syscall(C.c_long(217), C.c_uint(fd),
                                               C.c_void_p(view.address), C.c_uint(capacity)))
                error = C.get_errno()
                result = (-error if raw_result == -1 else raw_result) & MASK
                after = C.string_at(view.address, view.length)
                memory = view.check(after)
                memory.pop('payload_hex')
                position_after = os.lseek(fd, 0, os.SEEK_CUR) & MASK
                report['host_linux_getdents64_calls'] += 1
                row = dict(label=label, ordinal=report['host_linux_getdents64_calls'],
                           number=217, count=capacity, raw_result=raw_result, errno=error,
                           result=result, position_before=position_before, position_after=position_after,
                           before=encoded(before), after=encoded(after), memory=memory)
                log.write(json.dumps(row, sort_keys=True) + '\n')
                log.flush()
                return row
            finally:
                view.close()

        with tempfile.TemporaryDirectory(prefix='linux-dirent64-', dir=directory) as tmp:
            path = Path(tmp)
            names = [b'n' * n for n in (1, 3, 5, 7, 8, 9, 15, 17, 31, 63, 127, 255)]
            names += ['目录项'.encode(), b'nonutf8-\xff']
            for name in names:
                fd = os.open(os.fsencode(path) + b'/' + name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            (path / 'directory').mkdir()
            os.symlink('n', path / 'symlink')
            os.mkfifo(path / 'fifo')
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                frozen_names = sorted(os.listdir(os.fsencode(path)))
                baseline = call(fd, 65536, poison(65536, 211), 'full-snapshot')
                assert 0 < baseline['raw_result'] < 65536
                records = parse_linux(decoded(baseline['after']), baseline['raw_result'])
                assert len(records) <= 64
                assert sorted(decoded(r['name']) for r in records) == sorted(frozen_names + [b'.', b'..'])
                snapshot = b''.join(entry(decoded(r['name']), r['inode'], r['cookie'], r['dtype']) for r in records)
                (Path(directory) / 'linux-snapshot.bin').write_bytes(snapshot)
                native.write_json(Path(directory) / 'linux-snapshot.json', dict(
                    uname=list(platform.uname()), directory_device=os.stat(path).st_dev,
                    records=records, snapshot=native.identity(Path(directory) / 'linux-snapshot.bin'),
                    ordering='Observed filesystem order; dot entries are not reordered.',
                    cookie_semantics='Opaque. Error and zero-byte file-position movement is observed, not equated to emitted-record progress.'))
                report['linux_directory_records'] = len(records)
                for index in range(len(records) + 1):
                    start_cookie = 0 if index == 0 else records[index - 1]['cookie']
                    next_size = records[index]['reclen'] if index < len(records) else 24
                    capacities = sorted({0, 1, 19, 23, 24, next_size - 1, next_size,
                                         next_size + 1, next_size + 8, 4096})
                    for capacity in capacities:
                        os.lseek(fd, signed_cookie(start_cookie), os.SEEK_SET)
                        before = poison(capacity + 37, (index * 11 + capacity) & 255)
                        label = f'linux-cursor-{index:02d}-capacity-{capacity}'
                        reference = call(fd, capacity, before, label)
                        yield label, snapshot, request(len(records), index, start_cookie, capacity), before, reference
                for run, pattern in enumerate(((0, 23, 24, 32, 64, 280, 4096), (31, 48, 127, 512, 4096))):
                    os.lseek(fd, 0, os.SEEK_SET)
                    state = request(len(records))
                    for step in range(128):
                        capacity = pattern[step % len(pattern)]
                        state = state[:24] + struct.pack('<Q', capacity)
                        before = poison(capacity + 19, step & 255)
                        reference = call(fd, capacity, before, f'linux-resume-{run}-{step}')
                        yield f'linux-resume-{run}-{step}', snapshot, state, before, reference
                        expected = oracle(snapshot, state, before)
                        state = expected[1]
                        if expected[0] == 0:
                            break
                    else:
                        raise AssertionError('bounded retry schedule made no complete progress')
                assert sorted(os.listdir(os.fsencode(path))) == frozen_names
            finally:
                os.close(fd)
    report['host_linux_journal'] = native.identity(journal)

def observe_case(function, case, report, log, *, expect_match=True):
    name, snapshot, state, before, linux = case
    expected = oracle(snapshot, state, before)
    if linux is not None:
        assert linux['result'] == expected[0], (name, linux['result'], expected[0])
        assert decoded(linux['after']) == expected[2], name
        if 0 < linux['result'] < (1 << 63):
            assert linux['position_after'] == struct.unpack_from('<Q', expected[1], 16)[0]
        elif linux['position_before'] != linux['position_after']:
            report['linux_zero_or_error_position_changes'] += 1
    report['native_call_attempts'] += 1
    observed = native.observe(function, snapshot, state, before, expected)
    report['native_calls_completed'] += 1
    field = 'subject_native_calls' if expect_match else 'actual_native_control_calls'
    report[field] += 1
    row = dict(name=name, snapshot=encoded(snapshot), request=encoded(state), before=encoded(before),
               expected_return=expected[0], actual_return=observed['actual'],
               request_after=encoded(observed['request_after']), output_after=encoded(observed['output_after']),
               snapshot_unchanged=observed['snapshot_unchanged'],
               whole_buffer_oracle_matches=observed['whole_buffer_oracle_matches'],
               guarded_memory=observed['guarded_memory'], linux_reference=linux,
               expected_to_match=expect_match)
    if log is not None:
        log.write(json.dumps(row, sort_keys=True) + '\n')
        log.flush()
    assert observed['snapshot_unchanged'], name
    assert observed['whole_buffer_oracle_matches'] is expect_match, (name, observed['actual'], expected[0])
    return row

def mutation_sources():
    original = native.SOURCE.read_text()
    def change(text, old, new):
        assert text.count(old) == 1, old
        return text.replace(old, new)
    alignment = change(original, 'record_bias:u64 = const() {"value":27}',
                       'record_bias:u64 = const() {"value":23}')
    alignment = change(alignment, 'record_mask:u64 = const() {"value":18446744073709551608}',
                       'record_mask:u64 = const() {"value":18446744073709551612}')
    dtype = change(original, 'type_mask:u64 = const() {"value":15}',
                   'type_mask:u64 = const() {"value":255}')
    inode_line = '  inode:u64 = call(emit_snapshot,emit_row,word_width) {"function":"dirent64_snapshot_word"}\n'
    inode = change(original, inode_line, inode_line +
                   '  inode_mask:u64 = const() {"value":4294967295}\n' +
                   '  inode_low:u64 = bit.and(inode,inode_mask)\n')
    inode = change(inode, 'call(emit_output,emit_at,inode,word_width)',
                   'call(emit_output,emit_at,inode_low,word_width)')
    return dict(alignment4=alignment.encode(), dtype8=dtype.encode(), inode32=inode.encode())

def control_campaign(gate, compiler, output, report):
    rows = []
    case = ('compiled-control', entry(b'alpha', flags=0x10F8),
            request(1, cookie=0x1234567887654321, capacity=64), poison(96), None)
    for name, source in mutation_sources().items():
        directory = output / name
        directory.mkdir(parents=True, exist_ok=False)
        compiled = native.compile_twice(compiler, directory / 'objects', source, name=name)
        library, function, linked = native.admit_link(gate, compiled, directory / 'admission')
        with (directory / 'observation.jsonl').open('w') as log:
            observe_case(function, (name,) + case[1:], report, log, expect_match=False)
        rows.append(dict(name=name, compiled=compiled, linked=linked,
                         observation=native.identity(directory / 'observation.jsonl'),
                         discrepancy_detected=True, actual_native_control_calls=1))
    return rows

def artifact_inventory(output):
    output = Path(output).resolve()
    return {str(p.relative_to(output)): native.identity(p) for p in sorted(output.rglob('*'))
            if p.is_file() and p.relative_to(output).as_posix() not in ('report.json', 'report.json.new')}

def campaign(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=NATIVE_SCHEMA, status='RUNNING', mode='new-native-campaign',
                  output=str(output), started_unix=time.time(), actual_guest_executions=0,
                  native_call_attempts=0, native_calls_completed=0, linux_zero_or_error_position_changes=0,
                  subject_native_calls=0, actual_native_control_calls=0, host_linux_getdents64_calls=0,
                  actual_subject_hia_compilations=None, actual_control_hia_compilations=None,
                  actual_core_gate_compilations=None, default_runtime_integrated=False,
                  full_linux_acceptance='HOLD', system=list(platform.uname()), argv=sys.argv)
    native.write_json(output / 'report.json', report)
    try:
        built, handles = native.build(args.core_compiler, args.views_compiler_dir, output / 'build')
        gate_library, gate, library, function = handles
        report['build_report'] = native.identity(output / 'build/build-report.json')
        journal = output / 'native-cases.jsonl.xz'
        with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
            for case in model_cases():
                observe_case(function, case, report, log)
            report['model_native_calls'] = report['subject_native_calls']
            for case in linux_cases(output, report):
                observe_case(function, case, report, log)
        report['linux_compared_native_calls'] = report['subject_native_calls'] - report['model_native_calls']
        report['case_journal'] = native.identity(journal)
        report['controls'] = control_campaign(gate, Path(args.views_compiler_dir).resolve() / 'compiler-rebuilt-2',
                                               output / 'controls', report)
        assert report['actual_native_control_calls'] == 3
        assert report['native_calls_completed'] == report['subject_native_calls'] + 3
        assert report['native_call_attempts'] == report['native_calls_completed']
        native.verify_build(built)
        report['artifacts'] = artifact_inventory(output)
        report.update(status='PASS', whole_buffer_oracle=True, real_readonly_guarded_snapshots=True,
                      complete_object_and_loaded_text_bound=True, actual_native_prelink_calls=4)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        report.update(native.compilation_counts(output))
        report['finished_unix'] = time.time()
        report['seconds'] = report['finished_unix'] - report['started_unix']
        native.write_json(output / 'report.json', report)
    return report

def read_recorded_case(row):
    return (row['name'], decoded(row['snapshot']), decoded(row['request']),
            decoded(row['before']), row['linux_reference'])

def recheck_gate(gate, compiled, linked, directory):
    directory.mkdir(parents=True, exist_ok=False)
    payload = Path(linked['bundle']['path']).read_bytes()
    assert payload == native.bundle([Path(compiled['object']['path']).read_bytes()])
    code, output, scratch, memory = native.gate_call_guarded(gate, payload)
    (directory / 'output.bin').write_bytes(output)
    (directory / 'workspace.bin').write_bytes(scratch)
    assert code == 0
    assert output == Path(linked['gate_output']['path']).read_bytes()
    assert scratch == Path(linked['gate_workspace']['path']).read_bytes()
    return dict(code=code, full_output_and_workspace_identical=True,
                output=native.identity(directory / 'output.bin'),
                workspace=native.identity(directory / 'workspace.bin'))

def saved_verify(args):
    original_path = args.verify_only.resolve()
    original_receipt = native.identity(original_path)
    original = json.loads(original_path.read_bytes())
    assert original['schema'] == NATIVE_SCHEMA and original['status'] == 'PASS'
    assert original['mode'] == 'new-native-campaign'
    assert original['artifacts'] == artifact_inventory(original['output'])
    assert native.identity(original['build_report']['path']) == original['build_report']
    built = json.loads(Path(original['build_report']['path']).read_bytes())
    native.verify_build(built)
    assert original['actual_subject_hia_compilations'] == 2
    assert original['actual_control_hia_compilations'] == 6 and original['actual_core_gate_compilations'] == 1
    assert original['actual_native_control_calls'] == 3 and original['actual_native_prelink_calls'] == 4
    assert original['native_call_attempts'] == original['native_calls_completed'] == original['subject_native_calls'] + 3
    assert original['actual_guest_executions'] == 0 and not original['default_runtime_integrated']
    assert native.identity(original['host_linux_journal']['path']) == original['host_linux_journal']
    with lzma.open(original['host_linux_journal']['path'], 'rt', encoding='utf-8') as stream:
        linux_rows = [json.loads(line) for line in stream]
    assert len(linux_rows) == original['host_linux_getdents64_calls']
    assert [r['ordinal'] for r in linux_rows] == list(range(1, len(linux_rows) + 1))
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=NATIVE_SCHEMA, status='RUNNING', mode='saved-native-replay', output=str(output),
                  original=original_receipt, started_unix=time.time(), actual_guest_executions=0,
                  native_call_attempts=0, native_calls_completed=0, subject_native_calls=0,
                  actual_native_control_calls=0, actual_subject_hia_compilations=0,
                  actual_control_hia_compilations=0, actual_core_gate_compilations=0,
                  host_linux_getdents64_calls=0, linux_references_are_saved=True,
                  linux_zero_or_error_position_changes=0, default_runtime_integrated=False,
                  full_linux_acceptance='HOLD', argv=sys.argv)
    native.write_json(output / 'report.json', report)
    try:
        gate_library, gate, gate_binding = native.load_shared(built['gate']['shared']['path'],
                                                            built['gate']['object']['path'], 'f0', C.c_uint32)
        assert gate_binding == built['gate']['binding']
        report['gate_replays'] = [recheck_gate(gate, built['compiled'], built['linked'], output / 'gate-subject')]
        library, function, binding = native.load_shared(built['linked']['shared']['path'],
                                                        built['compiled']['object']['path'], native.EXPORT)
        assert binding == built['linked']['binding']
        journal = output / 'native-replay.jsonl.xz'
        with lzma.open(original['case_journal']['path'], 'rt', encoding='utf-8') as source:
            with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as target:
                for line in source:
                    row = json.loads(line)
                    reference = row['linux_reference']
                    if reference is not None:
                        assert reference == linux_rows[reference['ordinal'] - 1]
                    replayed = observe_case(function, read_recorded_case(row), report, target)
                    assert replayed == row
        assert report['subject_native_calls'] == original['subject_native_calls']
        report['case_journal'] = native.identity(journal)
        mutations = mutation_sources()
        assert {r['name'] for r in original['controls']} == set(mutations)
        assert len(original['controls']) == 3
        for control in original['controls']:
            name = control['name']
            compiled, linked = control['compiled'], control['linked']
            assert Path(compiled['source']['path']).read_bytes() == mutations[name]
            for item in compiled['compile_outputs']:
                assert native.identity(item['path']) == item
                assert Path(item['path']).read_bytes() == Path(compiled['object']['path']).read_bytes()
            report['gate_replays'].append(recheck_gate(gate, compiled, linked, output / ('gate-' + name)))
            control_library, control_function, binding = native.load_shared(
                linked['shared']['path'], compiled['object']['path'], native.EXPORT)
            assert binding == linked['binding']
            row = json.loads(Path(control['observation']['path']).read_text())
            with (output / (name + '.jsonl')).open('w') as log:
                replayed = observe_case(control_function, read_recorded_case(row), report, log, expect_match=False)
            assert replayed == row
        assert report['actual_native_control_calls'] == 3
        assert report['native_call_attempts'] == report['native_calls_completed'] == report['subject_native_calls'] + 3
        assert native.identity(original_path) == original_receipt
        assert original['artifacts'] == artifact_inventory(original['output'])
        native.verify_build(built)
        report['artifacts'] = artifact_inventory(output)
        report.update(status='PASS', complete_saved_byte_replay=True, actual_native_prelink_calls=4)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        report.update(native.compilation_counts(output))
        report['finished_unix'] = time.time()
        report['seconds'] = report['finished_unix'] - report['started_unix']
        native.write_json(output / 'report.json', report)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--verify-only', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.verify_only:
        if args.core_compiler is not None or args.views_compiler_dir is not None:
            parser.error('saved replay uses only --verify-only and a fresh --output')
        report = saved_verify(args)
    else:
        if args.core_compiler is None or args.views_compiler_dir is None:
            parser.error('a new campaign requires both --core-compiler and --views-compiler-dir')
        report = campaign(args)
    print(json.dumps(dict(status=report['status'], report=native.identity(args.output / 'report.json'),
                          subject_native_calls=report['subject_native_calls'],
                          actual_native_control_calls=report['actual_native_control_calls'],
                          host_linux_getdents64_calls=report['host_linux_getdents64_calls'],
                          actual_guest_executions=0), sort_keys=True))

if __name__ == '__main__':
    main()
