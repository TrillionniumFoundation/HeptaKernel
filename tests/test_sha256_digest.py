#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify complete native HIA SHA-256 with original and observed controlled imports."""
from __future__ import annotations

import argparse
import ast
import ctypes as C
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import secrets
import shutil
import signal
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('SHA-256 digest tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import sha256_digest_build_support as native
import test_sha256_compress as reference
from hia_object_snapshot import sealed_objects, verify_originals

MASK = (1 << 64) - 1
LIMIT = 1 << 61
SHAPE_ERROR = MASK - 21
DOUBLE_REFUSAL = MASK - 22
MAX_MESSAGE = 4096
MAX_EVENTS = 128
EVENT_ROOT_BYTES = MAX_MESSAGE + 384
FIXTURE = ROOT / 'tests/fixtures/sha256_compress_double.c'
FAILURE_STATUS = (1, 2, 22, (1 << 31) - 1, 1 << 31, (1 << 32) - 1,
                  1 << 32, (1 << 32) + 7, (1 << 63) - 1, 1 << 63, MASK - 21, MASK)
FAILURE_LENGTHS = (0, 55, 56, 63, 64, 65, 119, 120, 128, 129, 255, 256)
SUCCESS_LENGTHS = (0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 191,
                   192, 255, 256, 257, 1024, 4096)
sha, identity, elf = native.sha, native.identity, native.elf


class Root:
    def __init__(self, raw):
        self.owner = C.create_string_buffer(self.guarded(raw), len(raw) + 64)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


def derived(seed, label, size):
    return hashlib.shake_256(seed + b'\x00' + label.encode()).digest(size)


def shapes():
    rows = []
    for index, size in ((1, 32), (2, 352)):
        for bad in (0, size - 1, size + 1, (1 << 32) + size, MASK):
            lengths = [64, 32, 352]; lengths[index] = bad
            rows.append(tuple(lengths))
    rows.extend((bad, 32, 352) for bad in (LIMIT, LIMIT + 1, MASK))
    assert len(rows) == len(set(rows)) == 13
    return rows


def before_roots(seed, label, message, pattern='random'):
    if pattern == 'random':
        digest = derived(seed, label + '-digest', 32)
        scratch = derived(seed, label + '-scratch', 352)
    else:
        assert pattern in ('zero', 'ff', 'ramp')
        digest = dict(zero=bytes(32), ff=b'\xff' * 32, ramp=bytes(range(32)))[pattern]
        scratch = dict(zero=bytes(352), ff=b'\xff' * 352,
                       ramp=bytes(index % 256 for index in range(352)))[pattern]
    return [bytes(message), digest, scratch]


def real_cases(seed):
    rows = []
    def add(name, message, pattern='random'):
        rows.append(dict(name=name, graph='original', lengths=(len(message), 32, 352),
            before=before_roots(seed, name, message, pattern), statuses=[],
            kind='real-digest', replay_of=None))
    for length in range(131):
        add(f'original-length-{length}', derived(seed, f'message-{length}', length))
    add('original-abc', b'abc')
    add('original-nist-56', b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')
    add('original-multi-1024', bytes(range(256)) * 4)
    for length in (191, 192, 193, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 2048, 4096):
        add(f'original-large-{length}', derived(seed, f'large-{length}', length))
    for length in (0, 55, 56, 63, 64, 65, 120, 128):
        for pattern in ('zero', 'ff', 'ramp'):
            add(f'original-dirty-{length}-{pattern}',
                derived(seed, f'message-{length}', length), pattern)
    assert len(rows) == len({row['name'] for row in rows}) == 172
    originals = {row['name']: row for row in rows}
    for length in (0, 55, 56, 63, 64, 65, 120, 128):
        previous = originals[f'original-length-{length}']
        rows.append(dict(previous, name=f'original-replay-{length}',
            before=prediction(previous)['roots'], kind='real-replay', replay_of=previous['name']))
    assert len(rows) == 180
    return rows


def controlled_cases(seed):
    rows = []
    for length in SUCCESS_LENGTHS:
        name = f'controlled-success-{length}'
        message = derived(seed, name + '-message', length)
        rows.append(dict(name=name, graph='controlled', lengths=(length, 32, 352),
            before=before_roots(seed, name, message), statuses=[],
            kind='controlled-success', replay_of=None))
    for length in FAILURE_LENGTHS:
        calls = len(reference.padded(bytes(length))) // 64
        for at in range(calls):
            for status in FAILURE_STATUS:
                name = f'controlled-refusal-{length}-{at}-{status}'
                message = derived(seed, name + '-message', length)
                rows.append(dict(name=name, graph='controlled', lengths=(length, 32, 352),
                    before=before_roots(seed, name, message), statuses=[0] * at + [status],
                    kind='controlled-refusal', replay_of=None))
    assert len(rows) == len({row['name'] for row in rows}) == 392
    originals = {row['name']: row for row in rows}
    for length in (0, 56, 64, 128):
        previous = originals[f'controlled-refusal-{length}-0-{MASK}']
        rows.append(dict(previous, name=f'controlled-retry-{length}',
            before=prediction(previous)['roots'], statuses=[],
            kind='controlled-retry', replay_of=previous['name']))
    assert len(rows) == 396
    return rows


def shape_rows(seed, graph):
    rows = []
    for lengths in shapes():
        name = graph + '-shape-' + '-'.join(map(str, lengths))
        rows.append(dict(name=name, graph=graph, lengths=lengths,
            before=before_roots(seed, name, derived(seed, name + '-message', 64)),
            statuses=[], kind='shape-refusal', replay_of=None))
    return rows


def planned_cases(seed):
    rows = real_cases(seed) + shape_rows(seed, 'original')
    rows += controlled_cases(seed) + shape_rows(seed, 'controlled')
    assert len(rows) == len({row['name'] for row in rows}) == 602
    return rows


def fake_compression(block, state, index):
    assert len(block) == 64 and len(state) == 32
    changed = bytes((old ^ block[(7 * at + index) % 64] ^ (0x35 + index + at)) & 255
                    for at, old in enumerate(state))
    schedule = bytes((block[at % 64] + at + 3 * index + 0x67) & 255 for at in range(256))
    return changed, schedule


def prediction(case):
    """Complete padding and arithmetic model, with independent prime-derived K and IV."""
    before, lengths, graph = case['before'], tuple(case['lengths']), case['graph']
    assert len(before) == 3 and len(before[1]) == 32 and len(before[2]) == 352
    if lengths[1:] != (32, 352) or lengths[0] >= LIMIT:
        return dict(result=SHAPE_ERROR, roots=list(map(bytes, before)), events=[], compression_calls=0)
    assert lengths[0] == len(before[0])
    message, original_digest, prior_scratch = before
    scratch = bytearray(prior_scratch)
    scratch[64:96] = struct.pack('<8I', *reference.IV)
    events = []
    payload = reference.padded(message)
    calls = 0
    for index, offset in enumerate(range(0, len(payload), 64)):
        block = payload[offset:offset + 64]
        scratch[:64] = block
        call_before = [bytes(message), bytes(original_digest), bytes(scratch)]
        if graph == 'original':
            state, schedule = reference.compress(block, bytes(scratch[64:96]))
            status = 0
        else:
            assert graph == 'controlled'
            state, schedule = fake_compression(block, bytes(scratch[64:96]), index)
            status = case['statuses'][index] if index < len(case['statuses']) else 0
        scratch[64:96], scratch[96:352] = state, schedule
        calls += 1
        call_after = [bytes(message), bytes(original_digest), bytes(scratch)]
        if graph == 'controlled':
            events.append(dict(index=index, lengths=[64, 32, 256], relative_offsets=[0, 64, 96],
                result=status, bad_shape=0, before=call_before, after=call_after))
        if status:
            return dict(result=status, roots=call_after, events=events, compression_calls=calls)
    digest = bytes.fromhex(reference.digest_from_state(bytes(scratch[64:96])))
    if graph == 'original':
        assert digest == hashlib.sha256(message).digest()
    return dict(result=0, roots=[bytes(message), digest, bytes(scratch)],
                events=events, compression_calls=calls)


def controls():
    source = native.SOURCE.read_text()
    rows = []
    def add(name, old, new, *, scope=None, length=65, lengths=None, statuses=(), extra=()):
        if scope is None:
            assert not extra and source.count(old) == 1 and old != new
            before, after = old, new
        else:
            start = source.index('fn ' + scope + '(')
            end = source.index('\nend\n', start) + len('\nend\n')
            before = source[start:end]
            after = before
            for original, changed in ((old, new), *extra):
                assert after.count(original) == 1 and original != changed
                after = after.replace(original, changed, 1)
        assert source.count(before) == 1 and before != after
        actual_lengths = (length, 32, 352) if lengths is None else tuple(lengths)
        rows.append(dict(name=name, before=before, after=after, length=length,
            lengths=actual_lengths, statuses=list(statuses)))
    add('accept-digest-plus-one', 'digest_wanted:usize = const() {"value":32}',
        'digest_wanted:usize = const() {"value":33}', lengths=(65, 33, 352))
    add('accept-scratch-plus-one', 'scratch_wanted:usize = const() {"value":352}',
        'scratch_wanted:usize = const() {"value":353}', lengths=(65, 32, 353))
    for field, index, size in (('digest', 1, 32), ('scratch', 2, 352)):
        old = f'{field}_bytes:usize = buffer.len({field})'
        new = (f'{field}_full:usize = buffer.len({field})\n'
               f'  {field}_low:u32 = int.cast({field}_full) {{"mode":"wrap"}}\n'
               f'  {field}_bytes:usize = int.cast({field}_low) {{"mode":"wrap"}}')
        lengths = [65, 32, 352]; lengths[index] = (1 << 32) + size
        add('truncate-' + field + '-length', old, new, lengths=lengths)
    add('reject-valid-message-at-64', 'length_limit:usize = const() {"value":2305843009213693952}',
        'length_limit:usize = const() {"value":64}', length=64)
    add('wrong-shape-result', 'shape_error:u64 = const() {"value":18446744073709551594}',
        'shape_error:u64 = const() {"value":0}', lengths=(65, 31, 352))
    add('wrong-success-result', 'success:u64 = const() {"value":0}',
        'success:u64 = const() {"value":1}')
    add('wrong-first-initial-word', 'iv0:u64 = const() {"value":1779033703}',
        'iv0:u64 = const() {"value":1779033702}')
    add('omit-last-initial-word',
        'iv_written7:u32 = call(scratch,iv_at7,iv7) {"function":"sha256_digest_write_le32"}',
        'iv_written7:u32 = const() {"value":0}')
    add('wrong-padding-marker', 'padding_marker:u8 = const() {"value":128}',
        'padding_marker:u8 = const() {"value":127}', length=0)
    add('padding-boundary-too-low', 'length_field_at:usize = const() {"value":56}',
        'length_field_at:usize = const() {"value":55}', length=55)
    add('padding-boundary-too-high', 'length_field_at:usize = const() {"value":56}',
        'length_field_at:usize = const() {"value":57}', length=56)
    add('skip-first-padding-zero', 'first:usize = const() {"value":0}',
        'first:usize = const() {"value":1}', scope='sha256_digest_clear_block', length=56)
    add('skip-last-padding-zero', 'block_size:usize = const() {"value":64}',
        'block_size:usize = const() {"value":63}', scope='sha256_digest_clear_block', length=56)
    add('fill-padding-with-one', 'zero:u8 = const() {"value":0}',
        'zero:u8 = const() {"value":1}', scope='sha256_digest_clear_block')
    add('encode-byte-length-instead-of-bit-length', 'bits_per_byte:u64 = const() {"value":8}',
        'bits_per_byte:u64 = const() {"value":1}')
    add('little-endian-length-field', 'reversed:usize = int.sub.wrap(last,byte_index)',
        'zero_shift:usize = const() {"value":0}\n'
        '  reversed:usize = int.add.wrap(byte_index,zero_shift)')
    add('misplaced-length-field', 'field_at:usize = const() {"value":56}',
        'field_at:usize = const() {"value":55}', scope='sha256_digest_write_bit_length')
    add('copy-short-full-block', 'full_count:usize = const() {"value":64}',
        'full_count:usize = const() {"value":63}', length=128)
    add('ignore-message-block-offset', 'source_at:usize = int.add.wrap(byte_offset,byte_index)',
        'ignored_offset:usize = const() {"value":0}\n'
        '  source_at:usize = int.add.wrap(ignored_offset,byte_index)', length=128)
    add('skip-second-full-message-block', 'next_offset:usize = int.add.wrap(full_offset,full_count)',
        'wrong_advance:usize = const() {"value":128}\n'
        '  next_offset:usize = int.add.wrap(full_offset,wrong_advance)', length=128)
    add('ignore-full-block-refusal', 'full_ok:bool = compare.eq(full_status,full_zero)',
        'full_ok:bool = compare.eq(full_zero,full_zero)', length=128, statuses=(MASK,))
    add('ignore-overflow-block-refusal', 'overflow_ok:bool = compare.eq(overflow_status,overflow_zero)',
        'overflow_ok:bool = compare.eq(overflow_zero,overflow_zero)', length=56, statuses=(1 << 63,))
    add('ignore-final-block-refusal', 'final_ok:bool = compare.eq(final_status,final_zero)',
        'final_ok:bool = compare.eq(final_zero,final_zero)', length=0, statuses=((1 << 32) + 7,))
    add('truncate-provider-result-to-u32', '  ret(status)',
        '  low_status:u32 = int.cast(status) {"mode":"wrap"}\n'
        '  full_status:u64 = int.cast(low_status) {"mode":"wrap"}\n'
        '  ret(full_status)', scope='sha256_digest_compress_current', length=0, statuses=(1 << 32,))
    add('remap-provider-result-to-einval', '  ret(provider_status)',
        '  remapped:u64 = const() {"value":18446744073709551594}\n'
        '  ret(remapped)', length=0, statuses=((1 << 63) + 7,))
    add('publish-digest-before-compression', '  initial_offset:usize = const() {"value":0}',
        '  premature:u32 = call(init_digest,init_scratch) {"function":"sha256_digest_publish"}\n'
        '  initial_offset:usize = const() {"value":0}', statuses=(1,))
    add('clear-schedule-before-first-import', '  installed:u32 = const() {"value":0}',
        '  unowned_at:usize = const() {"value":96}\n'
        '  unowned_zero:u8 = const() {"value":0}\n'
        '  _ = buffer.store(scratch,unowned_at,unowned_zero)\n'
        '  installed:u32 = const() {"value":0}', scope='sha256_digest_initialize')
    add('modify-scratch-after-provider-return', '  ret(status)',
        '  erased_at:usize = const() {"value":96}\n'
        '  erased:u8 = const() {"value":0}\n'
        '  _ = buffer.store(scratch,erased_at,erased)\n'
        '  ret(status)', scope='sha256_digest_compress_current', length=0, statuses=(1,))
    add('little-endian-digest-publication', 'state_byte:usize = int.add.wrap(word_at,reversed)',
        'state_byte:usize = int.add.wrap(word_at,in_word)')
    add('omit-last-byte-of-each-digest-word', 'word_bytes:usize = const() {"value":4}',
        'word_bytes:usize = const() {"value":3}', scope='sha256_digest_publish')
    add('publish-from-wrong-state-offset', 'state_at:usize = const() {"value":64}',
        'state_at:usize = const() {"value":68}', scope='sha256_digest_publish')
    add('short-block-provider-view', 'block_size:usize = const() {"value":64}',
        'block_size:usize = const() {"value":63}', scope='sha256_digest_compress_current')
    add('shift-state-provider-view', 'state_at:usize = const() {"value":64}',
        'state_at:usize = const() {"value":65}', scope='sha256_digest_compress_current',
        extra=(('state_size:usize = const() {"value":32}', 'state_size:usize = const() {"value":31}'),))
    add('short-schedule-provider-view', 'schedule_size:usize = const() {"value":256}',
        'schedule_size:usize = const() {"value":255}', scope='sha256_digest_compress_current')
    add('write-before-shape-refusal',
        '  branch all_ok initialize(message,digest,scratch,message_bytes) invalid()',
        '  premature_at:usize = const() {"value":0}\n'
        '  premature_value:u8 = const() {"value":1}\n'
        '  _ = buffer.store(scratch,premature_at,premature_value)\n'
        '  branch all_ok initialize(message,digest,scratch,message_bytes) invalid()',
        lengths=(65, 31, 352))
    assert len(rows) == len({row['name'] for row in rows}) == 36
    return rows


def control_case(row):
    message = bytes((index * 37 + 19) & 255 for index in range(row['length']))
    return dict(name=row['name'], graph='controlled', lengths=row['lengths'],
        before=[message, b'\xa5' * 32, b'\xa5' * 352], statuses=row['statuses'],
        kind='compiled-control', replay_of=None)


def inventory(seed):
    return dict(schema='heptakernel.sha256-digest-cases.v1',
        oracle=dict(primes=list(reference.PRIMES), round_constants=list(reference.K),
            initial_words=list(reference.IV), exact_integer_derivation=True),
        guarded=[dict(name=row['name'], graph=row['graph'], lengths=list(row['lengths']),
            kind=row['kind'], replay_of=row['replay_of'], statuses=row['statuses'],
            before_sha256=[sha(raw) for raw in row['before']])
            for row in planned_cases(seed)],
        protected_bad_shapes={graph: [list(lengths) for lengths in shapes()]
                              for graph in ('original', 'controlled')},
        compiled_controls=[dict(name=row['name'], lengths=list(row['lengths']),
            statuses=row['statuses'], before_sha256=[sha(raw) for raw in control_case(row)['before']],
            source_change_before_sha256=sha(row['before'].encode()),
            source_change_after_sha256=sha(row['after'].encode()))
            for row in controls()])


class Event(C.Structure):
    _fields_ = [('arguments', C.c_uint64 * 6), ('result', C.c_uint64), ('bad_shape', C.c_uint64),
                ('before', C.c_ubyte * EVENT_ROOT_BYTES), ('after', C.c_ubyte * EVENT_ROOT_BYTES)]


assert C.sizeof(Event) == 64 + 2 * EVENT_ROOT_BYTES


class Double:
    def __init__(self, library):
        self.config = (C.c_uint64 * 4).in_dll(library, 'sha_digest_config')
        self.statuses = (C.c_uint64 * MAX_EVENTS).in_dll(library, 'sha_digest_statuses')
        self.stats = (C.c_uint64 * 3).in_dll(library, 'sha_digest_stats')
        self.events = (Event * MAX_EVENTS).in_dll(library, 'sha_digest_events')

    def configure_pointers(self, pointers, message_bytes, statuses):
        assert len(pointers) == 3 and 0 <= message_bytes <= MAX_MESSAGE
        assert len(statuses) <= MAX_EVENTS and all(0 <= value <= MASK for value in statuses)
        for area in (self.config, self.statuses, self.stats, self.events):
            C.memset(C.addressof(area), 0, C.sizeof(area))
        self.config[:] = (pointers[0], message_bytes, pointers[1], pointers[2])
        for index, status in enumerate(statuses):
            self.statuses[index] = status

    def observe(self, sizes):
        count, overflow, bad_shapes = map(int, self.stats)
        assert count <= MAX_EVENTS and overflow == 0
        total = sum(sizes)
        assert len(sizes) == 3 and sizes[1:] == (32, 352) and total <= EVENT_ROOT_BYTES
        def split(raw):
            assert len(raw) == EVENT_ROOT_BYTES and raw[total:] == bytes(EVENT_ROOT_BYTES - total)
            cuts = (0, sizes[0], sizes[0] + 32, total)
            return [raw[cuts[index]:cuts[index + 1]].hex() for index in range(3)]
        rows = []
        for index in range(count):
            event = self.events[index]
            rows.append(dict(index=index, arguments=list(map(int, event.arguments)),
                result=int(event.result), bad_shape=int(event.bad_shape),
                before_hex=split(bytes(event.before)), after_hex=split(bytes(event.after))))
        assert bad_shapes == sum(row['bad_shape'] for row in rows)
        return rows, dict(calls=count, overflow=overflow, bad_shapes=bad_shapes)


def expected_events(predicted, addresses):
    result = []
    for row in predicted['events']:
        scratch = addresses[2]
        arguments = [value for offset, size in zip(row['relative_offsets'], row['lengths'], strict=True)
                     for value in (scratch + offset, size)]
        result.append(dict(index=row['index'], arguments=arguments,
            result=row['result'], bad_shape=row['bad_shape'],
            before_hex=[raw.hex() for raw in row['before']],
            after_hex=[raw.hex() for raw in row['after']]))
    return result


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64] * 3
    function.restype = C.c_uint64
    parsed = elf(path.read_bytes()); section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


def source_paths():
    paths = {Path(__file__).resolve(), FIXTURE, *native.source_paths()}
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(paths | seen)


def verify_saved(path):
    """Replay complete original and controlled roots, import observations and exact inventory."""
    path = Path(path)
    seed = path.with_name('seed.bin').read_bytes()
    assert len(seed) == 32
    assert json.loads(path.with_name('case-inventory.json').read_bytes()) == inventory(seed)
    planned = {row['name']: row for row in planned_cases(seed)}
    variants = {row['name']: control_case(row) for row in controls()}
    assert not (set(planned) & set(variants))
    expected_order = list(planned) + list(variants)
    names, outputs, expected_attempts = [], {}, []
    counts = dict(original_graph=0, controlled_graph=0, shape_refusals=0,
                  replayed_calls=0, observed_imports=0, compiled_controls=0)
    root_bytes = guard_bytes = 0
    digests = []
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            name = row['name']; assert name not in names; names.append(name)
            case = variants[name] if row['compiled_control'] else planned[name]
            assert row['graph'] == case['graph'] and row['kind'] == case['kind']
            assert tuple(row['lengths']) == tuple(case['lengths'])
            assert row['statuses'] == case['statuses'] and row['replay_of'] == case['replay_of']
            sizes = tuple(map(len, case['before']))
            before_guarded = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 3
            for raw, size in zip(before_guarded + after_guarded, sizes * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            actual_roots = [raw[32:-32] for raw in after_guarded]
            assert before == case['before']
            if case['replay_of'] is not None:
                assert before == outputs[case['replay_of']]
                counts['replayed_calls'] += 1
            assert actual_roots[0] == before[0]
            ranges = row['allocation_ranges']
            assert ranges == sorted(ranges) and len(ranges) == 3
            assert all(first[1] <= second[0] for first, second in zip(ranges, ranges[1:]))
            assert sorted((address - 32, address + size + 32)
                for address, size in zip(row['addresses'], sizes, strict=True)) == [
                    tuple(interval) for interval in ranges]
            expected = prediction(case)
            assert row['expected_result'] == expected['result']
            assert row['expected_compressions'] == expected['compression_calls']
            wanted_events = expected_events(expected, row['addresses'])
            wanted_stats = dict(calls=len(wanted_events), overflow=0, bad_shapes=0)
            equal = (row['actual'] == expected['result'] and actual_roots == expected['roots'] and
                     row['import_events'] == wanted_events and row['import_stats'] == wanted_stats)
            assert equal is not row['compiled_control']
            attempt = {field: row[field] for field in ('name', 'graph', 'kind', 'lengths', 'statuses',
                'replay_of', 'expected_result', 'expected_compressions', 'compiled_control')}
            expected_attempts.extend((dict(attempt, stage='before_call'),
                dict(attempt, stage='returned', actual=row['actual'],
                     output_sha256=[sha(raw) for raw in after_guarded],
                     observed_imports=row['import_stats']['calls'])))
            if row['compiled_control']:
                counts['compiled_controls'] += 1
            else:
                outputs[name] = actual_roots
                root_bytes += sum(sizes); guard_bytes += 192
                counts[case['graph'] + '_graph'] += 1
                counts['shape_refusals'] += case['kind'] == 'shape-refusal'
                counts['observed_imports'] += len(row['import_events'])
                if case['graph'] == 'original' and expected['result'] == 0:
                    digest = hashlib.sha256(before[0]).hexdigest()
                    assert actual_roots[1].hex() == digest
                    digests.append(dict(name=name, message_bytes=len(before[0]),
                        actual_sha256=actual_roots[1].hex(), hashlib_sha256=digest,
                        expected_compressions=expected['compression_calls']))
    assert names == expected_order
    attempts = [json.loads(line) for line in path.with_name('attempts.jsonl').read_text().splitlines()]
    assert attempts == expected_attempts
    assert json.loads(path.with_name('message-digests.json').read_bytes()) == digests
    assert counts == dict(original_graph=193, controlled_graph=409, shape_refusals=26,
                         replayed_calls=12, observed_imports=919, compiled_controls=36)
    assert len(digests) == 180
    return dict(status='PASS', counts=counts, complete_root_bytes_compared=root_bytes,
        guard_bytes_compared=guard_bytes, complete_message_digests=len(digests),
        all_call_time_root_observations_replayed=True, exact_seeded_inventory_replayed=True,
        complete_guarded_roots_replayed=True, native_calls_added=0)


def protected_shapes(function, output, graph, double=None):
    directory = output / ('protected-' + graph); directory.mkdir()
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        signal.alarm(30)
        rows = []
        def send(payload):
            raw = json.dumps(payload, sort_keys=True).encode()
            position = 0
            while position < len(raw):
                written = os.write(writer, raw[position:])
                assert written > 0
                position += written
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            page = mmap.PAGESIZE
            mapping = mmap.mmap(-1, 3 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            base = C.addressof(C.c_char.from_buffer(mapping))
            pointers = [base + index * page for index in range(3)]
            if double is not None:
                double.configure_pointers(pointers, 64, [])
            assert libc.mprotect(base, 3 * page, 0) == 0
            for lengths in shapes():
                with (directory / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(lengths=lengths, stage='before_call')) + '\n')
                result = int(function(*(value for pointer, size in zip(pointers, lengths, strict=True)
                                        for value in (pointer, size))))
                assert result == SHAPE_ERROR
                if double is not None:
                    assert list(double.stats) == [0, 0, 0]
                row = dict(lengths=list(lengths), result=result)
                rows.append(row)
                with (directory / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(row, stage='returned')) + '\n')
            assert libc.mprotect(base, 3 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
            send(dict(status='PASS', graph=graph, native_calls=len(rows), cases=rows,
                observed_controlled_imports=0, separate_payload_pages=True,
                all_payload_pointers_inaccessible=True, valid_inaccessible_roots_qualified=False))
            os._exit(0)
        except BaseException as error:
            send(dict(status='FAIL', error=repr(error), native_calls=len(rows), cases=rows))
            os._exit(1)
    os.close(writer)
    chunks = []
    while True:
        chunk = os.read(reader, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(reader)
    _, status = os.waitpid(child, 0)
    raw = b''.join(chunks)
    (directory / 'child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == 0, (status, raw)
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 13 and result['graph'] == graph
    assert [tuple(row['lengths']) for row in result['cases']] == shapes()
    assert all(row['result'] == SHAPE_ERROR for row in result['cases'])
    assert result['observed_controlled_imports'] == 0
    native.write_json(directory / 'report.json', result)
    assert json.loads((directory / 'report.json').read_bytes()) == result
    assert json.loads((directory / 'child.stdout').read_bytes()) == result
    expected_attempts = []
    for row in result['cases']:
        expected_attempts.extend((dict(lengths=row['lengths'], stage='before_call'),
                                  dict(row, stage='returned')))
    attempts = [json.loads(line) for line in (directory / 'attempts.jsonl').read_text().splitlines()]
    assert attempts == expected_attempts
    return result, {path.name: identity(path) for path in sorted(directory.iterdir()) if path.is_file()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.sha256-digest-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', kernel_integration_qualified=False,
        privileged_operations=False, security_certification_claimed=False,
        constant_time_verified=False, padding_performed_by_native_caller=True,
        original_provider_body_unchanged=True, observed_controlled_import_calls=0,
        compiled_control_observed_import_calls=0, attempted_guarded_calls=0,
        attempted_control_calls=0, compiled_control_calls=0, cases=[])
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes(); assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        report['source_inputs'] = inputs
        tools = {}
        for name in ('cc', 'ld', 'nm'):
            path = shutil.which(name); assert path is not None, name
            tools[name] = identity(Path(path).resolve())
        tools['python'] = identity(Path(sys.executable).resolve())
        tools['python_hashlib'] = identity(Path(hashlib.__file__).resolve())
        backend_name = type(hashlib.sha256()).__module__
        module_bindings = dict(math=reference.module_tool_identity(reference.math),
            hashlib_backend=reference.module_tool_identity(sys.modules[backend_name]))
        tools['hashlib_backend'] = module_bindings['hashlib_backend']['file']
        tools['python_math'] = module_bindings['math']['file']
        report['module_bindings'] = module_bindings
        report['tools'] = tools
        report['python_runtime'] = dict(version=sys.version, hashlib_backend_module=backend_name)
        report['oracle'] = dict(source=identity(Path(reference.__file__)),
            round_constants_copied_from_production=False,
            round_constants=list(reference.K), initial_words=list(reference.IV),
            exact_prime_integer_roots=True, complete_schedule_and_scratch_compared=True)
        commands = []; report['commands'] = commands
        def command(argv, *, pass_fds=()):
            argv = list(map(str, argv))
            run = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            index = len(commands)
            stdout, stderr = output / f'command-{index}.stdout', output / f'command-{index}.stderr'
            stdout.write_bytes(run.stdout); stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv, returncode=run.returncode,
                                 stdout=identity(stdout), stderr=identity(stderr)))
            assert run.returncode == 0 and not run.stderr, commands[-1]
            return run.stdout
        double_objects = []
        for generation in range(2):
            target = output / f'controlled-provider-{generation}.o'
            command([tools['cc']['path'], '-std=c11', '-O2', '-fPIC', '-ffreestanding',
                '-fno-builtin', '-fno-stack-protector', '-Wall', '-Wextra', '-Werror',
                '-c', FIXTURE, '-o', target])
            double_objects.append(identity(target))
        assert Path(double_objects[0]['path']).read_bytes() == Path(double_objects[1]['path']).read_bytes()
        report['controlled_provider'] = dict(source=identity(FIXTURE), objects=double_objects,
            byte_identical_compiles=2, ordinary_gate_admitted=False,
            arithmetic_observer_only=True, original_compression_implementation=False)
        def link_controlled(caller, destination):
            paths = [Path(caller['path']), Path(double_objects[0]['path'])]
            hashes = [caller['object_sha256'], double_objects[0]['sha256']]
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            return dict(library=identity(destination),
                original_or_variant_caller_text=native.text_bindings({native.EXPORT: caller}, destination),
                ordinary_gate_admitted=False, sealed_object_sha256=hashes)
        original_library, original_function, reread_original = load_function(built['shared_library']['path'])
        controlled_link = link_controlled(built['caller'], output / 'controlled.so')
        controlled_library, controlled_function, reread_controlled = load_function(controlled_link['library']['path'])
        controlled_double = Double(controlled_library)
        report['controlled_link'] = controlled_link
        retained_libraries = [(original_library, reread_original), (controlled_library, reread_controlled)]
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        native.write_json(output / 'case-inventory.json', inventory(seed))
        report['case_inventory'] = identity(output / 'case-inventory.json')
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb',
                              compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(case, *, chosen=None, observer=None, expect_difference=False):
            before = case['before']; lengths = case['lengths']
            sizes = tuple(map(len, before))
            roots = [Root(raw) for raw in before]
            addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert all(first[1] <= second[0] for first, second in zip(ranges, ranges[1:]))
            predicted = prediction(case)
            if chosen is None:
                function = original_function if case['graph'] == 'original' else controlled_function
                active_double = None if case['graph'] == 'original' else controlled_double
            else:
                function, active_double = chosen, observer
            if active_double is not None:
                active_double.configure_pointers(addresses, sizes[0], case['statuses'])
            attempt = dict(name=case['name'], graph=case['graph'], kind=case['kind'],
                lengths=list(lengths), statuses=case['statuses'], replay_of=case['replay_of'],
                expected_result=predicted['result'], expected_compressions=predicted['compression_calls'],
                compiled_control=expect_difference)
            before_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='before_call'))
            result = int(function(*(value for root, size in zip(roots, lengths, strict=True)
                                    for value in (root.pointer, size))))
            after_guarded = [root.owner.raw for root in roots]
            if active_double is None:
                events, stats = [], dict(calls=0, overflow=0, bad_shapes=0)
            else:
                events, stats = active_double.observe(sizes)
            journal(dict(attempt, stage='returned', actual=result,
                output_sha256=[sha(raw) for raw in after_guarded], observed_imports=stats['calls']))
            row = dict(attempt, addresses=addresses, allocation_ranges=ranges, actual=result,
                import_events=events, import_stats=stats,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode()); trace.flush()
            actual = [root.read() for root in roots]
            assert actual[0] == before[0], (case['name'], 'read-only message changed')
            wanted_events = expected_events(predicted, addresses)
            wanted_stats = dict(calls=len(wanted_events), overflow=0, bad_shapes=0)
            equal = (result == predicted['result'] and actual == predicted['roots'] and
                     events == wanted_events and stats == wanted_stats)
            assert equal is not expect_difference, (case['name'], result, predicted['result'])
            if expect_difference:
                report['compiled_control_calls'] += 1
                report['compiled_control_observed_import_calls'] += stats['calls']
                return dict(name=case['name'], detected=True, normal_return=True, actual=result,
                    expected=predicted['result'], observed_imports=stats['calls'],
                    observed_bad_provider_shapes=stats['bad_shapes'], guards_unchanged=True,
                    actual_root_sha256=[sha(raw) for raw in actual],
                    expected_root_sha256=[sha(raw) for raw in predicted['roots']])
            report['observed_controlled_import_calls'] += stats['calls']
            report['cases'].append(dict(name=case['name'], graph=case['graph'], kind=case['kind'],
                lengths=list(lengths), statuses=case['statuses'], replay_of=case['replay_of'],
                result=result, complete_root_bytes_compared=sum(sizes),
                guard_bytes_compared=192, observed_controlled_imports=stats['calls'],
                expected_compressions=predicted['compression_calls']))
            return actual
        outputs, digests = {}, []
        for case in planned_cases(seed):
            if case['replay_of'] is not None:
                assert case['before'] == outputs[case['replay_of']]
                case['before'] = outputs[case['replay_of']]
            report['attempted_guarded_calls'] += 1
            actual = execute(case); outputs[case['name']] = actual
            if case['graph'] == 'original' and case['kind'] != 'shape-refusal':
                expected = hashlib.sha256(case['before'][0]).hexdigest()
                assert actual[1].hex() == expected
                digests.append(dict(name=case['name'], message_bytes=len(case['before'][0]),
                    actual_sha256=actual[1].hex(), hashlib_sha256=expected,
                    expected_compressions=prediction(case)['compression_calls']))
        assert len(report['cases']) == report['attempted_guarded_calls'] == 602
        assert report['observed_controlled_import_calls'] == 919 and len(digests) == 180
        native.write_json(output / 'message-digests.json', digests)
        report['message_digests'] = identity(output / 'message-digests.json')
        protected_original, original_files = protected_shapes(original_function, output, 'original')
        protected_controlled, controlled_files = protected_shapes(
            controlled_function, output, 'controlled', controlled_double)
        report['protected_shapes'] = dict(original=protected_original, controlled=protected_controlled)
        report['protected_files'] = dict(original=original_files, controlled=controlled_files)
        report['compiled_controls'] = []
        source = native.SOURCE.read_bytes()
        for index, control in enumerate(controls()):
            print(json.dumps(dict(stage='compile-normal-return-control',
                                  index=index, name=control['name'])), flush=True)
            old, new = control['before'].encode(), control['after'].encode()
            assert source.count(old) == 1 and old != new
            directory = output / f'control-{index}'; directory.mkdir()
            changed = source.replace(old, new, 1)
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, 'control', changed)
            assert compiled['abi'] == built['caller']['abi']
            linked = link_controlled(compiled, directory / 'control.so')
            library, function, reread = load_function(linked['library']['path'])
            retained_libraries.append((library, reread))
            observer = Double(library)
            report['attempted_control_calls'] += 1
            result = execute(control_case(control), chosen=function, observer=observer, expect_difference=True)
            report['compiled_controls'].append(dict(result, native=compiled, linked=linked,
                source_change=dict(before=control['before'], after=control['after'])))
        trace.close(); trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert report['attempted_control_calls'] == report['compiled_control_calls'] == len(controls()) == 36
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        for library, check_loaded in retained_libraries:
            check_loaded()
        assert identity(controlled_link['library']['path']) == controlled_link['library']
        assert controlled_link['sealed_object_sha256'] == [
            built['caller']['object_sha256'], double_objects[0]['sha256']]
        assert native.text_bindings({native.EXPORT: built['caller']},
            controlled_link['library']['path']) == controlled_link['original_or_variant_caller_text']
        for row in double_objects:
            assert identity(row['path']) == row
        assert Path(double_objects[0]['path']).read_bytes() == Path(double_objects[1]['path']).read_bytes()
        assert identity(FIXTURE) == report['controlled_provider']['source']
        for row, control in zip(report['compiled_controls'], controls(), strict=True):
            assert row['name'] == control['name']
            assert row['source_change'] == dict(before=control['before'], after=control['after'])
            compiled = row['native']; path = Path(compiled['path'])
            raw = path.read_bytes()
            assert sha(raw) == compiled['object_sha256']
            assert compiled['empty_PATH_identical_compiles'] == 2
            assert path.with_suffix('.hepta').read_bytes() == source.replace(
                control['before'].encode(), control['after'].encode(), 1)
            assert sha(path.with_suffix('.hepta').read_bytes()) == compiled['source_sha256']
            assert compiled['compiler_sha256'] == built['compilers']['disjoint']['sha256']
            assert native.abi_records(path) == compiled['abi'] == built['caller']['abi']
            text = elf(raw)['sections']['.text']['data']
            assert (len(text), sha(text)) == (compiled['text_bytes'], compiled['text_sha256'])
            assert identity(row['linked']['library']['path']) == row['linked']['library']
            assert row['linked']['sealed_object_sha256'] == [
                compiled['object_sha256'], double_objects[0]['sha256']]
            assert native.text_bindings({native.EXPORT: compiled},
                row['linked']['library']['path']) == row['linked']['original_or_variant_caller_text']
            receipts = {}
            for generation in range(2):
                stdout = path.with_name(f'control.compile-{generation}.stdout')
                stderr = path.with_name(f'control.compile-{generation}.stderr')
                assert stdout.read_bytes() == raw and stderr.read_bytes() == b''
                receipts[stdout.name] = identity(stdout); receipts[stderr.name] = identity(stderr)
            row['compilation_receipts'] = receipts
        assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        assert reference.module_tool_identity(reference.math) == module_bindings['math']
        assert reference.module_tool_identity(sys.modules[backend_name]) == module_bindings['hashlib_backend']
        for row in tools.values():
            assert identity(row['path']) == row
        for row in commands:
            assert identity(row['stdout']['path']) == row['stdout']
            assert identity(row['stderr']['path']) == row['stderr']
        assert identity(output / 'seed.bin') == report['seed']
        assert identity(output / 'case-inventory.json') == report['case_inventory']
        assert identity(output / 'message-digests.json') == report['message_digests']
        for graph, files in report['protected_files'].items():
            for row in files.values():
                assert identity(row['path']) == row
            assert json.loads(Path(files['report.json']['path']).read_bytes()) == report['protected_shapes'][graph]
            assert json.loads(Path(files['child.stdout']['path']).read_bytes()) == report['protected_shapes'][graph]
        original_graph_calls = sum(row['graph'] == 'original' for row in report['cases']) + protected_original['native_calls']
        controlled_graph_calls = sum(row['graph'] == 'controlled' for row in report['cases']) + protected_controlled['native_calls']
        actual_digest_calls = original_graph_calls + controlled_graph_calls
        assert (original_graph_calls, controlled_graph_calls, actual_digest_calls) == (206, 422, 628)
        assert len(report['compiled_controls']) == 36
        report.update(status='PASS', actual_digest_calls=actual_digest_calls,
            original_provider_graph_caller_calls=original_graph_calls,
            controlled_provider_graph_caller_calls=controlled_graph_calls,
            guarded_original_calls=602, guarded_shape_refusals=26,
            protected_bad_shape_calls=26, successful_original_graph_calls=180,
            controlled_successful_calls=24, controlled_refused_calls=372,
            actual_returned_root_replays=12, maximum_tested_message_bytes=4096,
            complete_hashlib_digests=180, observed_controlled_import_calls=919,
            compiled_normal_return_controls=36, total_native_caller_calls=actual_digest_calls + 36,
            complete_root_bytes_compared=replay['complete_root_bytes_compared'],
            guard_bytes_compared=replay['guard_bytes_compared'], guard_bytes_per_guarded_call=192,
            original_provider_body_instrumented=False,
            real_provider_compression_counts_are_expected_from_bound_source=True,
            controlled_imports_observed_directly=True,
            independent_trace_readback=replay, trace=identity(output / 'calls.jsonl.gz'),
            attempts=identity(output / 'attempts.jsonl'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiled_controls_not_added_to_original_caller_count=True,
            original_two_object_graph_ordinary_admitted=True,
            controlled_and_mutated_graphs_ordinary_admitted=False,
            standalone_stack=built['stack'])
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_digest_calls',
        'original_provider_graph_caller_calls', 'controlled_provider_graph_caller_calls',
        'guarded_original_calls', 'protected_bad_shape_calls',
        'observed_controlled_import_calls', 'compiled_normal_return_controls',
        'total_native_caller_calls', 'complete_hashlib_digests',
        'guest_executions', 'runtime_qualified', 'full_linux_acceptance')}))


if __name__ == '__main__':
    main()
