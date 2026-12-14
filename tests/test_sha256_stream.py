#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute streaming HIA against hashlib, complete-state oracles and import observations."""
from __future__ import annotations

import argparse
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
    raise SystemExit('SHA-256 streaming tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import sha256_stream_build_support as native
import test_sha256_compress as reference
from hia_object_snapshot import sealed_objects, verify_originals

sha, identity, elf = native.sha, native.identity, native.elf
MASK = (1 << 64) - 1
LIMIT = 1 << 61
INVALID = MASK - 21
OVERFLOW = MASK - 74
SIZES = {'init': 1, 'update': 2, 'final': 2}
MAX_EVENTS = 128
FIXTURE = ROOT / 'tests/fixtures/sha256_stream_compress_double.c'


def derived(seed, label, count):
    return hashlib.shake_256(seed + b'\0' + label.encode()).digest(count)


def initialized():
    result = bytearray(384)
    result[64:96] = struct.pack('<8I', *reference.IV)
    struct.pack_into('<4Q', result, 352, 0, 0, native.MAGIC, 1)
    return bytes(result)


def metadata_valid(context):
    total, buffered, magic, phase = struct.unpack_from('<4Q', context, 352)
    return total < LIMIT and buffered == total % 64 and magic == native.MAGIC and phase == 1


def fake_compression(block, state, index):
    changed = bytes((value ^ block[(7 * at + index) % 64] ^ (0x35 + index + at)) & 255
                    for at, value in enumerate(state))
    workspace = bytes((block[at % 64] + at + 3 * index + 0x67) & 255 for at in range(256))
    return changed, workspace


def prediction(operation, before, lengths, graph, statuses):
    """Block-concatenation oracle, independent of the production byte-at-a-time loop."""
    assert graph in ('original', 'controlled')
    assert operation in SIZES and len(before) == SIZES[operation]
    context = bytes(before[-1])
    assert len(context) == 384
    result = dict(result=INVALID, roots=list(map(bytes, before)), events=[], compressions=0)
    if lengths[-1] != 384 or operation == 'final' and lengths[0] != 32:
        return result
    if operation == 'init':
        result.update(result=0, roots=[initialized()])
        return result
    if not metadata_valid(context):
        return result
    total, buffered = struct.unpack_from('<2Q', context, 352)
    if operation == 'update' and lengths[0] > LIMIT - 1 - total:
        result['result'] = OVERFLOW
        return result
    if operation == 'update':
        assert lengths[0] == len(before[0])
        if not lengths[0]:
            result['result'] = 0
            return result
    state = bytearray(context)
    struct.pack_into('<Q', state, 376, 3)
    events = []
    digest_before = bytes(before[0]) if operation == 'final' else bytes(32)

    def compress():
        index = result['compressions']
        snapshot = bytes(state)
        if graph == 'original':
            chaining, workspace = reference.compress(bytes(state[:64]), bytes(state[64:96]))
            status = 0
        else:
            chaining, workspace = fake_compression(bytes(state[:64]), bytes(state[64:96]), index)
            status = statuses[index] if index < len(statuses) else 0
        state[64:96], state[96:352] = chaining, workspace
        result['compressions'] += 1
        if graph == 'controlled':
            events.append(dict(index=index, lengths=[64, 32, 256], offsets=[0, 64, 96],
                result=status, bad_shape=0, before_hex=snapshot.hex(), after_hex=bytes(state).hex(),
                digest_before_hex=digest_before.hex(), digest_after_hex=digest_before.hex()))
        return status

    if operation == 'update':
        joined = context[:buffered] + before[0]
        complete_bytes = len(joined) // 64 * 64
        for offset in range(0, complete_bytes, 64):
            state[:64] = joined[offset:offset + 64]
            status = compress()
            if status:
                result.update(result=status, roots=[before[0], bytes(state)], events=events)
                return result
            state[:64] = bytes(64)
        remainder = joined[complete_bytes:]
        state[:len(remainder)] = remainder
        struct.pack_into('<2Q', state, 352, total + len(before[0]), len(remainder))
        struct.pack_into('<Q', state, 376, 1)
        result.update(result=0, roots=[before[0], bytes(state)], events=events)
    else:
        padding = context[:buffered] + b'\x80'
        padding += bytes((55 - buffered) % 64)
        padding += (total * 8).to_bytes(8, 'big')
        assert len(padding) in (64, 128)
        for offset in range(0, len(padding), 64):
            state[:64] = padding[offset:offset + 64]
            status = compress()
            if status:
                result.update(result=status, roots=[before[0], bytes(state)], events=events)
                return result
        digest = bytes.fromhex(reference.digest_from_state(bytes(state[64:96])))
        struct.pack_into('<Q', state, 376, 2)
        result.update(result=0, roots=[digest, bytes(state)], events=events)
    return result


def step(operation, payload=b'', *, lengths=None, statuses=(), digest_message=None):
    if lengths is None:
        lengths = [384] if operation == 'init' else [len(payload), 384]
    return dict(operation=operation, payload_hex=bytes(payload).hex(), lengths=list(lengths),
                statuses=list(statuses), digest_message_hex=(None if digest_message is None
                                                           else bytes(digest_message).hex()))


def scenarios(seed):
    rows = []
    def add(name, context, steps, graph='original'):
        rows.append(dict(name=name, initial_context_hex=bytes(context).hex(), graph=graph, steps=steps))

    def message_case(name, message, chunks):
        assert b''.join(chunks) == message
        dirty = derived(seed, name + '-context', 384)
        out = derived(seed, name + '-digest', 32)
        steps = [step('init'), step('update')]
        steps.extend(step('update', chunk) for chunk in chunks)
        steps.extend((step('final', out, digest_message=message), step('final', out),
                      step('update'), step('init'), step('final', out, digest_message=b'')))
        add(name, dirty, steps)

    for size in (*range(131), 191, 192, 193, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4096, 8192):
        name = f'partition-{size}'
        message = derived(seed, name, size)
        sizes = derived(seed, name + '-sizes', size + 1)
        chunks, offset = [], 0
        while offset < size:
            count = min(size - offset, 1 + sizes[offset] % 97)
            chunks.append(message[offset:offset + count])
            offset += count
        message_case(name, message, chunks)
    for size in (1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 255):
        message = derived(seed, f'split-{size}', size)
        for cut in sorted({0, size, size // 2, *(n for n in (1, 55, 56, 63, 64, 65, size - 1) if 0 <= n <= size)}):
            message_case(f'split-{size}-at-{cut}', message, [message[:cut], b'', message[cut:]])
        message_case(f'bytewise-{size}', message, [message[n:n + 1] for n in range(size)])
    message_case('nist-abc', b'abc', [b'a', b'b', b'c'])
    nist = b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'
    message_case('nist-56', nist, [nist[:55], nist[55:]])

    for field, offset in (('total', 352), ('buffered', 360), ('magic', 368), ('phase', 376)):
        for bit in range(64):
            context = bytearray(initialized())
            value = struct.unpack_from('<Q', context, offset)[0] ^ (1 << bit)
            struct.pack_into('<Q', context, offset, value)
            if metadata_valid(context):
                continue
            add(f'invalid-{field}-bit-{bit}', context,
                [step('update', b'abc'), step('final', b'\xa5' * 32)])
    for phase in (0, 2, 3, MASK):
        context = bytearray(initialized())
        struct.pack_into('<Q', context, 376, phase)
        add(f'phase-{phase}', context, [step('update', b'', lengths=[MASK, 384]),
                                      step('final', b'\xa5' * 32)])
    for size in (0, 383, 385, (1 << 32) + 384, MASK):
        add(f'bad-context-size-{size}', initialized(),
            [step('init', lengths=[size]), step('update', b'abc', lengths=[3, size]),
             step('final', b'\xa5' * 32, lengths=[32, size])])
    for size in (0, 31, 33, (1 << 32) + 32, MASK):
        add(f'bad-digest-size-{size}', initialized(),
            [step('final', b'\xa5' * 32, lengths=[size, 384])])
    for length in (LIMIT, LIMIT + 1, MASK):
        add(f'oversize-update-{length}', initialized(), [step('update', b'', lengths=[length, 384])])
    for remaining in (0, 1, 63, 64, 65):
        total = LIMIT - 1 - remaining
        context = bytearray(initialized())
        context[:64] = derived(seed, f'near-limit-{remaining}', 64)
        struct.pack_into('<2Q', context, 352, total, total % 64)
        payload = derived(seed, f'near-limit-message-{remaining}', remaining)
        add(f'cumulative-limit-{remaining}', context,
            [step('update', payload), step('update', b'x'), step('update'),
             step('final', b'\xa5' * 32), step('init'),
             step('final', b'\xa5' * 32, digest_message=b'')])

    failure_statuses = (1, (1 << 32) + 7, 1 << 63, MASK - 21, MASK)
    for buffered in (0, 1, 55, 56, 63):
        context = bytearray(initialized())
        context[:buffered] = derived(seed, f'controlled-prefix-{buffered}', buffered)
        struct.pack_into('<2Q', context, 352, buffered, buffered)
        for length in (0, 1, 63, 64, 65, 128):
            payload = derived(seed, f'controlled-{buffered}-{length}', length)
            calls = (buffered + length) // 64
            add(f'controlled-success-update-{buffered}-{length}', context,
                [step('update', payload), step('final', b'\xa5' * 32)], 'controlled')
            for index in sorted({0, calls - 1}) if calls else ():
                for status in failure_statuses:
                    add(f'controlled-refusal-update-{buffered}-{length}-{index}-{status}', context,
                        [step('update', payload, statuses=[0] * index + [status]),
                         step('update', b'abc'), step('final', b'\xa5' * 32), step('init'),
                         step('final', b'\xa5' * 32)], 'controlled')
        calls = 1 if buffered < 56 else 2
        for index in range(calls):
            for status in failure_statuses:
                add(f'controlled-refusal-final-{buffered}-{index}-{status}', context,
                    [step('final', b'\xa5' * 32, statuses=[0] * index + [status]),
                     step('final', b'\xa5' * 32), step('update'), step('init'),
                     step('final', b'\xa5' * 32)], 'controlled')
    assert len(rows) == len({row['name'] for row in rows})
    return rows


def controls():
    source = native.SOURCE.read_text()
    result = []
    def add(name, function, before, after, context, action):
        start = source.index('fn ' + function + '(')
        end = source.index('\nend\n', start) + 5
        body = source[start:end]
        assert body.count(before) == 1 and before != after
        changed = body.replace(before, after)
        result.append(dict(name=name, before=body, after=changed,
            case=dict(name='control-' + name, initial_context_hex=bytes(context).hex(),
                      graph='controlled', steps=[action])))
    active = initialized()
    wrong = bytearray(active); struct.pack_into('<Q', wrong, 368, 0)
    add('accept-wrong-magic', 'sha256_stream_active', 'compare.eq(magic,expected_magic)',
        'compare.eq(magic,magic)', wrong, step('update', b'x'))
    ended = bytearray(active); struct.pack_into('<Q', ended, 376, 2)
    add('accept-finalized', 'sha256_stream_active', 'compare.eq(phase,active)',
        'compare.eq(phase,phase)', ended, step('final', b'\xa5' * 32))
    wrong = bytearray(active); struct.pack_into('<Q', wrong, 360, 1)
    add('accept-mismatched-buffer', 'sha256_stream_active', 'compare.eq(buffered,tail)',
        'compare.eq(buffered,buffered)', wrong, step('update', b'x'))
    near_limit = bytearray(active); struct.pack_into('<2Q', near_limit, 352, LIMIT - 1, 63)
    add('accept-cumulative-overflow', 'native_sha256_stream_update',
        'maximum:u64 = const() {"value":2305843009213693951}',
        'maximum:u64 = const() {"value":2305843009213693952}', near_limit, step('update', b'x'))
    add('leave-reset-metadata-dirty', 'native_sha256_stream_init',
        'end:usize = const() {"value":384}', 'end:usize = const() {"value":352}',
        b'\xa5' * 384, step('init'))
    add('wrong-count-publication', 'native_sha256_stream_update',
        'int.add.wrap(publish_total,published_length)',
        'int.add.wrap(published_length,published_length)', active, step('update', b'abc'))
    add('retain-active-after-final', 'native_sha256_stream_final',
        'finalized:u64 = const() {"value":2}', 'finalized:u64 = const() {"value":1}',
        active, step('final', b'\xa5' * 32))
    prefix = bytearray(active); prefix[:3] = b'abc'; struct.pack_into('<2Q', prefix, 352, 3, 3)
    add('byte-length-padding', 'sha256_stream_write_bit_length',
        'bits_per_byte:u64 = const() {"value":8}', 'bits_per_byte:u64 = const() {"value":1}',
        prefix, step('final', b'\xa5' * 32))
    add('wrong-padding-byte', 'native_sha256_stream_final',
        'marker:u8 = const() {"value":128}', 'marker:u8 = const() {"value":127}',
        active, step('final', b'\xa5' * 32))
    add('premature-digest-publication', 'native_sha256_stream_final',
        '  buffered_at:usize = const() {"value":360}',
        '  premature:u32 = call(prepare_digest,prepare_context) {"function":"sha256_stream_publish"}\n'
        '  buffered_at:usize = const() {"value":360}',
        active, step('final', b'\xa5' * 32, statuses=[1 << 63]))
    add('ignore-update-provider-refusal', 'native_sha256_stream_update',
        'accepted:bool = compare.eq(status,zero_status)',
        'accepted:bool = compare.eq(zero_status,zero_status)',
        active, step('update', bytes(range(64)), statuses=[1 << 63]))
    add('truncate-provider-result', 'native_sha256_stream_update',
        '  ret(provider_status)',
        '  low_status:u32 = int.cast(provider_status) {"mode":"wrap"}\n'
        '  truncated:u64 = int.cast(low_status) {"mode":"wrap"}\n'
        '  ret(truncated)', active,
        step('update', bytes(range(64)), statuses=[(1 << 32) + 7]))
    add('short-compression-block', 'sha256_stream_compress_current',
        'block_size:usize = const() {"value":64}', 'block_size:usize = const() {"value":63}',
        active, step('update', bytes(range(64))))
    assert len(result) == len({row['name'] for row in result}) == 13
    return result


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


class Event(C.Structure):
    _fields_ = [('arguments', C.c_uint64 * 6), ('result', C.c_uint64), ('bad_shape', C.c_uint64),
                ('before', C.c_ubyte * 384), ('after', C.c_ubyte * 384),
                ('digest_before', C.c_ubyte * 32), ('digest_after', C.c_ubyte * 32)]


assert C.sizeof(Event) == 896


class Double:
    def __init__(self, library):
        self.config = (C.c_uint64 * 2).in_dll(library, 'sha_stream_config')
        self.statuses = (C.c_uint64 * MAX_EVENTS).in_dll(library, 'sha_stream_statuses')
        self.stats = (C.c_uint64 * 3).in_dll(library, 'sha_stream_stats')
        self.events = (Event * MAX_EVENTS).in_dll(library, 'sha_stream_events')

    def configure(self, context, digest, statuses):
        assert len(statuses) <= MAX_EVENTS and all(0 <= value <= MASK for value in statuses)
        for area in (self.config, self.statuses, self.stats, self.events):
            C.memset(C.addressof(area), 0, C.sizeof(area))
        self.config[:] = [context, digest]
        for index, value in enumerate(statuses):
            self.statuses[index] = value

    def read(self):
        count, overflow, bad_shape = map(int, self.stats)
        assert count <= MAX_EVENTS and overflow == 0
        events = []
        for index in range(count):
            event = self.events[index]
            events.append(dict(index=index, arguments=list(event.arguments), result=int(event.result),
                bad_shape=int(event.bad_shape), before_hex=bytes(event.before).hex(),
                after_hex=bytes(event.after).hex(), digest_before_hex=bytes(event.digest_before).hex(),
                digest_after_hex=bytes(event.digest_after).hex()))
        assert bad_shape == sum(row['bad_shape'] for row in events)
        return events


def load_functions(path):
    path = Path(path)
    library = C.CDLL(str(path))
    functions = {}
    for operation, name in zip(SIZES, native.EXPORTS, strict=True):
        function = getattr(library, name)
        function.argtypes = [C.c_void_p, C.c_uint64] * SIZES[operation]
        function.restype = C.c_uint64
        functions[operation] = function
    parsed = elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(functions['init'], C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, functions, reread


def expected_events(predicted, context_address):
    result = []
    for row in predicted['events']:
        event = {key: value for key, value in row.items() if key not in ('lengths', 'offsets')}
        event['arguments'] = [value for offset, size in zip(row['offsets'], row['lengths'], strict=True)
                              for value in (context_address + offset, size)]
        result.append(event)
    return result


def replay(path):
    path = Path(path)
    seed = path.with_name('seed.bin').read_bytes()
    assert len(seed) == 32
    planned = scenarios(seed)
    variants = controls()
    inventory = planned + [row['case'] for row in variants]
    assert json.loads(path.with_name('case-inventory.json').read_bytes()) == inventory
    variant_names = {row['case']['name'] for row in variants}
    expected_calls = [(case, index, action) for case in inventory
                      for index, action in enumerate(case['steps'])]
    contexts = {case['name']: bytes.fromhex(case['initial_context_hex']) for case in inventory}
    counts = dict(original_calls=0, controlled_calls=0, compiled_control_calls=0,
                  import_observations=0, shape_or_metadata_refusals=0,
                  overflow_refusals=0, provider_refusals=0, hashlib_digests=0)
    expected_journal, digests = [], []
    complete_root_bytes = guard_bytes = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        records = 0
        for record, planned_call in zip(stream, expected_calls, strict=True):
            case, index, action = planned_call
            row = json.loads(record)
            assert row['scenario'] == case['name'] and row['step'] == index
            assert row['action'] == action and row['graph'] == case['graph']
            variant = case['name'] in variant_names
            assert row['compiled_control'] == variant
            before = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            wanted = ([bytes.fromhex(action['payload_hex'])] if action['operation'] != 'init' else [])
            wanted.append(contexts[case['name']])
            assert before == [Root.guarded(raw) for raw in wanted]
            assert len(after) == len(before)
            for actual, original in zip(after, before, strict=True):
                assert len(actual) == len(original)
                assert actual[:32] == b'\x69' * 32 and actual[-32:] == b'\xb7' * 32
            observed = [raw[32:-32] for raw in after]
            if action['operation'] == 'update':
                assert observed[0] == wanted[0]
            ranges = sorted((address - 32, address + len(raw) + 32)
                            for address, raw in zip(row['addresses'], wanted, strict=True))
            assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
            expected = prediction(action['operation'], wanted, action['lengths'],
                                  case['graph'], action['statuses'])
            equal = (row['result'] == expected['result'] and observed == expected['roots'] and
                     row['import_events'] == expected_events(expected, row['addresses'][-1]))
            assert equal is not variant, (case['name'], index)
            contexts[case['name']] = observed[-1]
            expected_journal.extend((dict(scenario=case['name'], step=index, stage='before_call'),
                dict(scenario=case['name'], step=index, stage='returned', result=row['result'],
                     guarded_output_sha256=[sha(raw) for raw in after])))
            if variant:
                counts['compiled_control_calls'] += 1
            else:
                counts[case['graph'] + '_calls'] += 1
                counts['import_observations'] += len(row['import_events'])
                counts['shape_or_metadata_refusals'] += (row['result'] == INVALID and
                                                         expected['compressions'] == 0)
                counts['overflow_refusals'] += (row['result'] == OVERFLOW and
                                                expected['compressions'] == 0)
                counts['provider_refusals'] += (row['result'] != 0 and expected['compressions'] > 0)
                complete_root_bytes += sum(map(len, wanted))
                guard_bytes += 64 * len(wanted)
            message = action['digest_message_hex']
            if message is not None:
                assert not variant and case['graph'] == 'original' and action['operation'] == 'final'
                expected_hash = hashlib.sha256(bytes.fromhex(message)).hexdigest()
                assert row['result'] == 0 and observed[0].hex() == expected_hash
                digests.append(dict(scenario=case['name'], step=index, message_bytes=len(message) // 2,
                                    actual=observed[0].hex(), hashlib=expected_hash))
                counts['hashlib_digests'] += 1
            records += 1
    assert records == len(expected_calls)
    attempts = [json.loads(line) for line in path.with_name('attempts.jsonl').read_text().splitlines()]
    assert attempts == expected_journal
    return dict(status='PASS', counts=counts, records=records,
        complete_root_bytes_compared=complete_root_bytes, guard_bytes_compared=guard_bytes,
        complete_state_and_schedule_replayed=True, context_sequence_continuity_replayed=True,
        hashlib_comparisons=digests, native_calls_added=0)


def protected_cases():
    """Fixed abstract calls; saved observations cannot choose their own expected result."""
    cases = []
    def add(name, operation, roots, lengths, expected, scope):
        cases.append(dict(name=name, operation=operation, roots=roots, lengths=lengths,
                          expected=expected, scope=scope))
    for size in (0, 383, 385, (1 << 32) + 384, MASK):
        add(f'context-{size}-init', 'init', ['blocked-context'], [size],
            INVALID, 'all-roots-inaccessible-shape')
        add(f'context-{size}-update', 'update', ['blocked-other', 'blocked-context'], [1, size],
            INVALID, 'all-roots-inaccessible-shape')
        add(f'context-{size}-final', 'final', ['blocked-other', 'blocked-context'], [32, size],
            INVALID, 'all-roots-inaccessible-shape')
    for size in (0, 31, 33, (1 << 32) + 32, MASK):
        add(f'digest-{size}-final', 'final', ['blocked-other', 'blocked-context'], [size, 384],
            INVALID, 'all-roots-inaccessible-shape')
    for size in (LIMIT, LIMIT + 1, MASK):
        add(f'overflow-{size}', 'update', ['blocked-context', 'active-context'], [size, 384],
            OVERFLOW, 'inaccessible-input-overflow')
    add('empty-update', 'update', ['blocked-context', 'active-context'], [0, 384],
        0, 'inaccessible-empty-input')
    add('invalid-metadata-update', 'update', ['blocked-context', 'invalid-context'], [MASK, 384],
        INVALID, 'inaccessible-input-invalid-metadata')
    add('invalid-metadata-final', 'final', ['blocked-context', 'invalid-context'], [32, 384],
        INVALID, 'inaccessible-output-invalid-metadata')
    assert len(cases) == len({row['name'] for row in cases}) == 26
    return cases


def replay_protected(output):
    """Rebind every saved protected call and journal entry without invoking native code."""
    output = Path(output)
    inventory = output / 'protected-case-inventory.json'
    observations = output / 'protected-refusals.json'
    attempts = output / 'protected-attempts.jsonl'
    cases = protected_cases()
    assert json.loads(inventory.read_bytes()) == cases
    result = json.loads(observations.read_bytes())
    assert result['schema'] == 'heptakernel.sha256-stream-protected.v1'
    assert result['status'] == 'PASS' and result['native_calls'] == len(cases)
    mapping = result['mapping']
    base, page = mapping['base'], mapping['page_size']
    assert isinstance(base, int) and base > 0 and isinstance(page, int)
    assert page >= 4096 and page & (page - 1) == 0 and base % page == 0
    assert mapping['bytes'] == 3 * page
    assert mapping['mprotect_result'] == mapping['restore_result'] == 0
    fields = mapping['proc_maps_line'].split()
    low, high = (int(value, 16) for value in fields[0].split('-'))
    assert low <= base and base + 3 * page <= high and fields[1][:3] == '---'
    pattern = bytes((at * 29 + 17) & 255 for at in range(3 * page))
    assert bytes.fromhex(mapping['before_hex']) == pattern
    assert bytes.fromhex(mapping['after_hex']) == pattern
    addresses = result['root_addresses']
    assert set(addresses) == {'blocked-context', 'blocked-other', 'active-context', 'invalid-context'}
    assert addresses['blocked-context'] == base and addresses['blocked-other'] == base + page
    ranges = [(base, base + 3 * page)]
    for name in ('active-context', 'invalid-context'):
        pointer = addresses[name]
        assert isinstance(pointer, int) and pointer > 32
        ranges.append((pointer - 32, pointer + 384 + 32))
    ranges.sort()
    assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
    guarded = {'active-context': Root.guarded(initialized()).hex(),
               'invalid-context': Root.guarded(bytes(384)).hex()}
    expected_rows, expected_journal = [], []
    for case in cases:
        arguments = [value for name, length in zip(case['roots'], case['lengths'], strict=True)
                     for value in (addresses[name], length)]
        snapshots = {name: guarded[name] for name in case['roots'] if name in guarded}
        expected_rows.append(dict(case=case, arguments=arguments, result=case['expected'],
                                  before_guarded_hex=snapshots, after_guarded_hex=snapshots))
        hashes = {name: sha(bytes.fromhex(raw)) for name, raw in snapshots.items()}
        expected_journal.extend((
            dict(name=case['name'], operation=case['operation'], arguments=arguments,
                 scope=case['scope'], stage='before_call', guarded_input_sha256=hashes),
            dict(name=case['name'], stage='returned', result=case['expected'],
                 guarded_output_sha256=hashes)))
    assert result['calls'] == expected_rows
    assert [json.loads(line) for line in attempts.read_text().splitlines()] == expected_journal
    return dict(status='PASS', native_calls=len(cases), records=len(expected_rows),
                journal_entries=len(expected_journal), ordered_inventory_replayed=True,
                complete_accessible_contexts_and_guards_replayed=True,
                protected_mapping_unchanged_bytes=3 * page,
                mapping_permissions_observed_in_child=True, native_calls_added=0,
                observations=identity(observations), inventory=identity(inventory),
                attempts=identity(attempts))


def protected_refusals(functions, output):
    """Invalid outer shapes cannot touch roots; length/metadata refusal cannot touch input."""
    observations = output / 'protected-refusals.json'
    cases = protected_cases()
    native.write_json(output / 'protected-case-inventory.json', cases)
    (output / 'protected-attempts.jsonl').write_text('')
    child = os.fork()
    if child == 0:
        signal.alarm(30)
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            page = mmap.PAGESIZE
            mapping = mmap.mmap(-1, 3 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            base = C.addressof(C.c_char.from_buffer(mapping))
            mapping[:] = bytes((at * 29 + 17) & 255 for at in range(3 * page))
            mapping_record = dict(base=base, page_size=page, bytes=3 * page,
                                  before_hex=mapping[:].hex())
            protected = libc.mprotect(base, 3 * page, 0)
            mapping_record['mprotect_result'] = protected
            assert protected == 0
            for line in Path('/proc/self/maps').read_text().splitlines():
                low, high = (int(value, 16) for value in line.split()[0].split('-'))
                if low <= base and base + 3 * page <= high:
                    mapping_record['proc_maps_line'] = line
                    break
            assert mapping_record['proc_maps_line'].split()[1][:3] == '---'
            accessible = {'active-context': Root(initialized()), 'invalid-context': Root(bytes(384))}
            addresses = {'blocked-context': base, 'blocked-other': base + page,
                         **{name: root.pointer for name, root in accessible.items()}}
            rows = []
            for case in cases:
                arguments = [value for name, length in zip(case['roots'], case['lengths'], strict=True)
                             for value in (addresses[name], length)]
                before = {name: accessible[name].owner.raw for name in case['roots'] if name in accessible}
                with (output / 'protected-attempts.jsonl').open('a') as stream:
                    stream.write(json.dumps(dict(name=case['name'], operation=case['operation'],
                        arguments=arguments, scope=case['scope'], stage='before_call',
                        guarded_input_sha256={name: sha(raw) for name, raw in before.items()})) + '\n')
                actual = int(functions[case['operation']](*arguments))
                after = {name: accessible[name].owner.raw for name in before}
                with (output / 'protected-attempts.jsonl').open('a') as stream:
                    stream.write(json.dumps(dict(name=case['name'], stage='returned', result=actual,
                        guarded_output_sha256={name: sha(raw) for name, raw in after.items()})) + '\n')
                rows.append(dict(case=case, arguments=arguments, result=actual,
                    before_guarded_hex={name: raw.hex() for name, raw in before.items()},
                    after_guarded_hex={name: raw.hex() for name, raw in after.items()}))
                assert actual == case['expected'] and before == after
            restored = libc.mprotect(base, 3 * page, mmap.PROT_READ | mmap.PROT_WRITE)
            mapping_record['restore_result'] = restored
            assert restored == 0
            mapping_record['after_hex'] = mapping[:].hex()
            mapping.close()
            native.write_json(observations, dict(schema='heptakernel.sha256-stream-protected.v1',
                status='PASS', native_calls=len(rows), mapping=mapping_record,
                root_addresses=addresses, calls=rows))
            os._exit(0)
        except BaseException as error:
            native.write_json(observations, dict(status='FAIL', error=repr(error)))
            os._exit(1)
    _, status = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(status) == 0, status
    return replay_protected(output)


def verify_retained_artifacts(report, built):
    """Recheck the recorded original and controlled graph custody after execution."""
    output = Path(report['output'])
    assert report['native_report'] == identity(report['native_report']['path'])
    paths = sorted({Path(__file__).resolve(), FIXTURE,
                    Path(reference.__file__).resolve(), *native.source_paths()})
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in paths}
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
    assert set(report['tools']) == {'cc', 'ld', 'nm', 'python'}
    for row in report['tools'].values():
        assert identity(row['path']) == row
    assert report['oracle']['source'] == identity(Path(reference.__file__))
    assert report['oracle']['initial_words'] == list(reference.IV)
    assert report['oracle']['round_constants'] == list(reference.K)
    assert report['oracle']['hashlib_backend'] == reference.module_tool_identity(
        sys.modules[type(hashlib.sha256()).__module__])
    provider = report['controlled_provider']
    assert provider['source'] == identity(FIXTURE)
    assert provider['byte_identical_compiles'] == 2 and provider['ordinary_gate_admitted'] is False
    assert len(provider['objects']) == 2
    for generation, row in enumerate(provider['objects']):
        assert row == identity(output / f'controlled-provider-{generation}.o')
    assert provider['objects'][0]['sha256'] == provider['objects'][1]['sha256']
    variants = controls()
    assert len(report['compiled_variants']) == len(variants) == 13
    callers = [built['caller']]
    destinations = [output / 'controlled.so']
    for variant, observed in zip(variants, report['compiled_variants'], strict=True):
        assert observed['name'] == variant['name']
        assert observed['normal_return'] is True and observed['detected'] is True
        source = native.SOURCE.read_text()
        assert source.count(variant['before']) == 1
        changed = source.replace(variant['before'], variant['after']).encode()
        caller = observed['caller']
        path = Path(caller['path'])
        assert path.parent == output / ('control-' + variant['name']) and path.suffix == '.o'
        raw = path.read_bytes()
        assert sha(raw) == caller['object_sha256'] and sha(changed) == caller['source_sha256']
        assert path.with_suffix('.hepta').read_bytes() == changed
        section = elf(raw)['sections']['.text']['data']
        assert len(section) == caller['text_bytes'] and sha(section) == caller['text_sha256']
        assert native.abi_records(path) == caller['abi']
        for generation in range(2):
            assert path.with_name(f'caller.compile-{generation}.stdout').read_bytes() == raw
            assert path.with_name(f'caller.compile-{generation}.stderr').read_bytes() == b''
        assert caller['compiler_sha256'] == built['compilers']['disjoint']['sha256']
        assert caller['empty_PATH_identical_compiles'] == 2
        callers.append(caller)
        destinations.append(path.with_name('controlled.so'))
    assert len(report['controlled_links']) == len(callers) == 14
    for caller, destination, link in zip(callers, destinations, report['controlled_links'], strict=True):
        assert link['library'] == identity(destination)
        assert link['ordinary_gate_admitted'] is False and link['admitted_production_graph'] is False
        assert link['sealed_object_sha256'] == [caller['object_sha256'], provider['objects'][0]['sha256']]
        assert link['caller_text'] == native.text_bindings({'stream': caller}, destination)
    assert len(report['commands']) == 2 + 2 * len(report['controlled_links'])
    for index, command in enumerate(report['commands']):
        assert command['returncode'] == 0
        for kind in ('stdout', 'stderr'):
            assert command[kind] == identity(output / f'command-{index}.{kind}')
        assert command['stderr']['bytes'] == 0
    if 'raw_files' in report:
        actual = {path.name: identity(path) for path in sorted(output.iterdir())
                  if path.is_file() and path.name != 'report.json'}
        assert report['raw_files'] == actual
    return dict(status='PASS', controlled_provider_objects=2, controlled_libraries=14,
                compiled_variants=13, complete_caller_texts_rebound=True,
                source_snapshots_rebound=True, native_calls_added=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.sha256-stream-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', original_provider_body_unchanged=True,
        controlled_provider_arithmetic_is_not_original=True)
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        paths = sorted({Path(__file__).resolve(), FIXTURE,
                        Path(reference.__file__).resolve(), *native.source_paths()})
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in paths}
        report['source_inputs'] = inputs
        for name, row in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        tools = {name: identity(Path(shutil.which(name) or '').resolve()) for name in ('cc', 'ld', 'nm')}
        tools['python'] = identity(Path(sys.executable).resolve())
        report['tools'] = tools
        report['oracle'] = dict(source=identity(Path(reference.__file__)),
            prime_derived_constants=True, initial_words=list(reference.IV), round_constants=list(reference.K),
            complete_context_and_schedule_compared=True,
            hashlib_backend=reference.module_tool_identity(sys.modules[type(hashlib.sha256()).__module__]))
        commands = []
        report['commands'] = commands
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
            destination = output / f'controlled-provider-{generation}.o'
            command([tools['cc']['path'], '-std=c11', '-O2', '-fPIC', '-ffreestanding',
                '-fno-builtin', '-fno-stack-protector', '-Wall', '-Wextra', '-Werror',
                '-c', FIXTURE, '-o', destination])
            double_objects.append(identity(destination))
        assert double_objects[0]['sha256'] == double_objects[1]['sha256']
        report['controlled_provider'] = dict(source=identity(FIXTURE), objects=double_objects,
            byte_identical_compiles=2, ordinary_gate_admitted=False)
        links = []
        report['controlled_links'] = links
        def link_controlled(caller, destination):
            objects = [Path(caller['path']), Path(double_objects[0]['path'])]
            hashes = [caller['object_sha256'], double_objects[0]['sha256']]
            with sealed_objects(objects, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(objects, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            links.append(dict(library=identity(destination), ordinary_gate_admitted=False,
                admitted_production_graph=False, sealed_object_sha256=hashes,
                caller_text=native.text_bindings({'stream': caller}, destination)))
            return load_functions(destination)
        original_library, original_functions, original_reread = load_functions(built['shared_library']['path'])
        controlled_library, controlled_functions, controlled_reread = link_controlled(
            built['caller'], output / 'controlled.so')
        controlled_double = Double(controlled_library)
        retained = [(original_library, original_reread), (controlled_library, controlled_reread)]
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        planned, variants = scenarios(seed), controls()
        native.write_json(output / 'case-inventory.json', planned + [row['case'] for row in variants])
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb', compresslevel=6, mtime=0)
        report['attempted_original_calls'] = report['attempted_control_calls'] = 0
        def execute(case, *, functions=None, double=None, variant=False):
            context = Root(bytes.fromhex(case['initial_context_hex']))
            if functions is None:
                functions = original_functions if case['graph'] == 'original' else controlled_functions
                double = None if case['graph'] == 'original' else controlled_double
            for index, action in enumerate(case['steps']):
                operation = action['operation']
                roots = ([] if operation == 'init' else [Root(bytes.fromhex(action['payload_hex']))]) + [context]
                before = [root.read() for root in roots]
                addresses = [root.pointer for root in roots]
                ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner)) for root in roots)
                assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
                expected = prediction(operation, before, action['lengths'], case['graph'], action['statuses'])
                if double is not None:
                    double.configure(context.pointer, addresses[0] if operation == 'final' else 0,
                                     action['statuses'])
                before_guarded = [root.owner.raw for root in roots]
                with (output / 'attempts.jsonl').open('a') as stream:
                    stream.write(json.dumps(dict(scenario=case['name'], step=index, stage='before_call'), sort_keys=True) + '\n')
                report['attempted_control_calls' if variant else 'attempted_original_calls'] += 1
                result = int(functions[operation](*(value for root, length in zip(roots, action['lengths'], strict=True)
                                                   for value in (root.pointer, length))))
                after_guarded = [root.owner.raw for root in roots]
                events = [] if double is None else double.read()
                with (output / 'attempts.jsonl').open('a') as stream:
                    stream.write(json.dumps(dict(scenario=case['name'], step=index, stage='returned', result=result,
                        guarded_output_sha256=[sha(raw) for raw in after_guarded]), sort_keys=True) + '\n')
                record = dict(scenario=case['name'], step=index, action=action, graph=case['graph'],
                    compiled_control=variant, addresses=addresses, result=result, import_events=events,
                    before_guarded_hex=[raw.hex() for raw in before_guarded],
                    after_guarded_hex=[raw.hex() for raw in after_guarded])
                trace.write((json.dumps(record, sort_keys=True) + '\n').encode()); trace.flush()
                observed = [root.read() for root in roots]
                if operation == 'update':
                    assert observed[0] == before[0]
                equal = (result == expected['result'] and observed == expected['roots'] and
                         events == expected_events(expected, context.pointer))
                assert equal is not variant, (case['name'], index, result, expected['result'])
                if action['digest_message_hex'] is not None:
                    assert result == 0 and observed[0] == hashlib.sha256(bytes.fromhex(action['digest_message_hex'])).digest()
        for case in planned:
            execute(case)
        variant_rows = []
        report['compiled_variants'] = variant_rows
        for control in variants:
            directory = output / ('control-' + control['name'])
            directory.mkdir()
            source = native.SOURCE.read_text()
            assert source.count(control['before']) == 1
            changed = source.replace(control['before'], control['after']).encode()
            caller = native.unified.strict.compile_twice(Path(built['compilers']['disjoint']['path']),
                                                         directory, 'caller', changed)
            library, functions, reread = link_controlled(caller, directory / 'controlled.so')
            retained.append((library, reread))
            execute(control['case'], functions=functions, double=Double(library), variant=True)
            variant_rows.append(dict(name=control['name'], caller=caller, normal_return=True, detected=True))
        trace.close(); trace = None
        verified = replay(output / 'calls.jsonl.gz')
        report['replay'] = verified
        report['protected_refusals'] = protected_refusals(original_functions, output)
        for library, reread in retained:
            reread()
        assert native.verify(built) == built
        report['custody'] = verify_retained_artifacts(report, built)
        report['raw_files'] = {path.name: identity(path) for path in sorted(output.iterdir()) if path.is_file()}
        assert verify_retained_artifacts(report, built) == report['custody']
        report['status'] = 'PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], counts=report['replay']['counts'],
        protected_native_calls=report['protected_refusals']['native_calls'],
        complete_root_bytes_compared=report['replay']['complete_root_bytes_compared'])))


if __name__ == '__main__':
    main()
