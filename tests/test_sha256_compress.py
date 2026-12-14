#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify one-block SHA-256 native compression with an independent integer oracle."""
from __future__ import annotations

import argparse
import ast
import ctypes as C
import gzip
import hashlib
import json
import math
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
    raise SystemExit('SHA-256 compression tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import sha256_compress_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
SIZES = (64, 32, 256)
SHAPE_ERROR = MASK64 - 21
sha, identity, elf = native.sha, native.identity, native.elf


def module_tool_identity(module):
    """Distinguish file-backed native modules from explicit built-in interpreter modules."""
    specification = module.__spec__
    assert specification is not None and specification.name == module.__name__
    location = getattr(module, '__file__', None)
    if location is None:
        assert module.__name__ in sys.builtin_module_names
        assert specification.origin == 'built-in' and not specification.has_location
        return dict(module=module.__name__, kind='built-in', origin='built-in',
                    file=identity(Path(sys.executable).resolve()))
    path = Path(location).resolve()
    assert specification.has_location and Path(specification.origin).resolve() == path
    return dict(module=module.__name__, kind='file', origin=specification.origin,
                file=identity(path))


def primes(count):
    result = []
    candidate = 2
    while len(result) < count:
        if all(candidate % divisor for divisor in range(2, math.isqrt(candidate) + 1)):
            result.append(candidate)
        candidate += 1
    return tuple(result)


def integer_cube_root(value):
    """Floor cube root by exact integer bisection, never a float approximation."""
    assert value >= 0
    low, high = 0, 1 << ((value.bit_length() + 2) // 3)
    while low + 1 < high:
        middle = (low + high) // 2
        if middle ** 3 <= value:
            low = middle
        else:
            high = middle
    result = high if high ** 3 <= value else low
    assert result ** 3 <= value < (result + 1) ** 3
    return result


PRIMES = primes(64)
K = tuple(integer_cube_root(p << 96) & MASK32 for p in PRIMES)
IV = tuple(math.isqrt(p << 64) & MASK32 for p in PRIMES[:8])


def rotate(value, amount):
    assert 0 <= value <= MASK32 and 0 < amount < 32
    return ((value >> amount) | (value << (32 - amount))) & MASK32


def compress(block, state):
    """Scalar FIPS 180-4 recurrence, with a fresh list of all 64 schedule words."""
    assert len(block) == 64 and len(state) == 32
    original = struct.unpack('<8I', state)
    schedule = list(struct.unpack('>16I', block))
    for index in range(16, 64):
        x, y = schedule[index - 15], schedule[index - 2]
        lower0 = rotate(x, 7) ^ rotate(x, 18) ^ (x >> 3)
        lower1 = rotate(y, 17) ^ rotate(y, 19) ^ (y >> 10)
        schedule.append((schedule[index - 16] + lower0 +
                         schedule[index - 7] + lower1) & MASK32)
    a, b, c, d, e, f, g, h = original
    for constant, word in zip(K, schedule, strict=True):
        upper1 = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)
        choose = (e & f) ^ ((~e & MASK32) & g)
        temp1 = (h + upper1 + choose + constant + word) & MASK32
        upper0 = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (upper0 + majority) & MASK32
        a, b, c, d, e, f, g, h = ((temp1 + temp2) & MASK32, a, b, c,
                                  (d + temp1) & MASK32, e, f, g)
    combined = [(old + final) & MASK32 for old, final in
                zip(original, (a, b, c, d, e, f, g, h), strict=True)]
    return struct.pack('<8I', *combined), struct.pack('<64I', *schedule)


def padded(message):
    assert len(message) < 1 << 61
    result = message + b'\x80' + bytes((55 - len(message)) % 64)
    result += (8 * len(message)).to_bytes(8, 'big')
    assert len(result) % 64 == 0 and len(result) > len(message)
    return result


def digest_from_state(state):
    assert len(state) == 32
    return struct.pack('>8I', *struct.unpack('<8I', state)).hex()


def prediction(before, lengths):
    assert tuple(map(len, before)) == SIZES
    if tuple(lengths) != SIZES:
        return SHAPE_ERROR, list(map(bytes, before))
    state, schedule = compress(before[0], before[1])
    return 0, [bytes(before[0]), state, schedule]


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


def derived(seed, name, size):
    return hashlib.shake_256(seed + b'\x00' + name.encode()).digest(size)


def shape_cases():
    rows = []
    for index, size in enumerate(SIZES):
        for bad in (0, size - 1, size + 1, (1 << 32) + size, MASK64):
            lengths = list(SIZES); lengths[index] = bad
            rows.append(tuple(lengths))
    assert len(set(rows)) == len(rows) == 15
    return rows


def messages(seed):
    fixed = [
        ('empty', b''),
        ('abc', b'abc'),
        ('nist-56', b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    ]
    fixed.extend((f'ramp-{size}', bytes(index % 256 for index in range(size)))
                 for size in (55, 56, 63, 64, 65, 119, 120, 127, 128, 129))
    fixed.append(('multi-1024', bytes(range(256)) * 4))
    fixed.extend((f'seeded-{size}', derived(seed, f'message-{size}', size))
                 for size in (1, 7, 31, 54, 57, 66, 255, 256, 257, 1023, 1024, 4096))
    assert len(fixed) == len({name for name, _ in fixed}) == 26
    assert len(dict(fixed)['nist-56']) == 56
    return fixed


def planned_cases(seed):
    rows = []
    states = (bytes(32), b'\xff' * 32, struct.pack('<8I', *IV), bytes(range(32)))
    blocks = (bytes(64), b'\xff' * 64, bytes(range(64)), derived(seed, 'matrix-block', 64))
    workspaces = (bytes(256), b'\xff' * 256, bytes(range(256)),
                  derived(seed, 'matrix-workspace', 256))
    for si, state in enumerate(states):
        for bi, block in enumerate(blocks):
            for wi, workspace in enumerate(workspaces):
                rows.append(dict(name=f'matrix-{si}-{bi}-{wi}', kind='arbitrary-state',
                    before=[block, state, workspace], lengths=SIZES,
                    replay_of=None, prior_state_of=None, message=None, block_index=None))
    for index in range(128):
        name = f'seeded-state-{index}'
        before = [derived(seed, name + '-block', 64),
                  derived(seed, name + '-state', 32),
                  derived(seed, name + '-workspace', 256)]
        rows.append(dict(name=name, kind='arbitrary-state', before=before, lengths=SIZES,
            replay_of=None, prior_state_of=None, message=None, block_index=None))
        if index < 16:
            rows.append(dict(name='replay-' + name, kind='state-replay',
                before=prediction(before, SIZES)[1], lengths=SIZES,
                replay_of=name, prior_state_of=None, message=None, block_index=None))
    for name, message in messages(seed):
        state = struct.pack('<8I', *IV)
        previous = None
        payload = padded(message)
        for index, offset in enumerate(range(0, len(payload), 64)):
            label = f'message-{name}-block-{index}'
            before = [payload[offset:offset + 64], state,
                      derived(seed, label + '-workspace', 256)]
            rows.append(dict(name=label, kind='message-block', before=before, lengths=SIZES,
                replay_of=None, prior_state_of=previous, message=name, block_index=index))
            state = compress(before[0], state)[0]
            previous = label
        assert digest_from_state(state) == hashlib.sha256(message).hexdigest()
    for lengths in shape_cases():
        name = 'shape-' + '-'.join(map(str, lengths))
        rows.append(dict(name=name, kind='shape-refusal', lengths=lengths,
            before=[derived(seed, name + '-block', 64), derived(seed, name + '-state', 32),
                    derived(seed, name + '-workspace', 256)],
            replay_of=None, prior_state_of=None, message=None, block_index=None))
    assert len(rows) == len({row['name'] for row in rows}) == 389
    assert sum(row['kind'] == 'message-block' for row in rows) == 166
    return rows


def controls():
    source = native.SOURCE.read_text()
    def within(function, old, new):
        start = source.index('fn ' + function + '(')
        end = source.index('\nend\n', start) + len('\nend\n')
        original = source[start:end]
        assert original.count(old) == 1 and old != new
        return original, original.replace(old, new, 1)
    rows = [
        ('accept-message-plus-one', 'block_bytes:usize = const() {"value":64}',
         'block_bytes:usize = const() {"value":65}', (65, 32, 256)),
        ('accept-state-plus-one', 'hash_bytes:usize = const() {"value":32}',
         'hash_bytes:usize = const() {"value":33}', (64, 33, 256)),
        ('accept-workspace-plus-one', 'schedule_bytes:usize = const() {"value":256}',
         'schedule_bytes:usize = const() {"value":257}', (64, 32, 257)),
    ]
    for index, name in enumerate(('message', 'state', 'workspace')):
        old = f'{name}_bytes:usize = buffer.len({name})'
        new = (f'{name}_full:usize = buffer.len({name})\n'
               f'  {name}_low:u32 = int.cast({name}_full) {{"mode":"wrap"}}\n'
               f'  {name}_bytes:usize = int.cast({name}_low) {{"mode":"wrap"}}')
        lengths = list(SIZES); lengths[index] += 1 << 32
        rows.append((f'truncate-{name}-length-to-u32', old, new, tuple(lengths)))
    rows.extend([
        ('wrong-shape-result', 'shape_error:u64 = const() {"value":18446744073709551594}',
         'shape_error:u64 = const() {"value":0}', (63, 32, 256)),
        ('wrong-success-result', 'success:u64 = const() {"value":0}',
         'success:u64 = const() {"value":1}', SIZES),
    ])
    scoped = [
        ('wrong-message-endian', 'sha256_read_be32',
         'shift0:u64 = const() {"value":24}', 'shift0:u64 = const() {"value":16}'),
        ('wrong-state-endian', 'sha256_read_le32',
         'shift0:u64 = const() {"value":0}', 'shift0:u64 = const() {"value":8}'),
        ('wrong-written-endian', 'sha256_write_le32',
         'shift0:u64 = const() {"value":0}', 'shift0:u64 = const() {"value":8}'),
        ('wrong-small-sigma0', 'sha256_small0',
         'amount0:u64 = const() {"value":7}', 'amount0:u64 = const() {"value":8}'),
        ('wrong-small-sigma1', 'sha256_small1',
         'amount2:u64 = const() {"value":10}', 'amount2:u64 = const() {"value":9}'),
        ('wrong-big-sigma0', 'sha256_big0',
         'amount1:u64 = const() {"value":13}', 'amount1:u64 = const() {"value":12}'),
        ('wrong-big-sigma1', 'sha256_big1',
         'amount2:u64 = const() {"value":25}', 'amount2:u64 = const() {"value":24}'),
        ('wrong-choose', 'sha256_choose',
         'inverse:u64 = bit.xor(x,mask)', 'inverse:u64 = bit.or(x,mask)'),
        ('wrong-majority', 'sha256_majority',
         'first:u64 = bit.xor(xy,xz)', 'first:u64 = bit.or(xy,xz)'),
    ]
    rows.extend((name, *within(function, old, new), SIZES)
                for name, function, old, new in scoped)
    rows.extend([
        ('wrong-first-round-constant', 'constant0:u64 = const() {"value":1116352408}',
         'constant0:u64 = const() {"value":1116352409}', SIZES),
        ('wrong-last-round-constant', 'constant63:u64 = const() {"value":3329325298}',
         'constant63:u64 = const() {"value":3329325299}', SIZES),
        ('wrong-schedule-predecessor', 'back7:usize = const() {"value":7}',
         'back7:usize = const() {"value":8}', SIZES),
        ('omit-last-schedule-word', 'full_count:usize = const() {"value":64}',
         'full_count:usize = const() {"value":63}', SIZES),
        ('omit-last-round', 'round_count:usize = const() {"value":64}',
         'round_count:usize = const() {"value":63}', SIZES),
        ('wrong-round-permutation',
         'jump rounds(t_state,t_workspace,round_next,newa,ta,tb,tc,newe,te,tf,tg)',
         'jump rounds(t_state,t_workspace,round_next,newa,tb,ta,tc,newe,te,tf,tg)', SIZES),
        ('xor-instead-of-feedforward-addition', 'added0:u64 = int.add.wrap(previous0,fa)',
         'added0:u64 = bit.xor(previous0,fa)', SIZES),
        ('omit-last-state-word',
         'final_store7:u32 = call(final_state,final_at7,final_word7) {"function":"sha256_write_le32"}',
         'final_store7:u32 = const() {"value":0}', SIZES),
        ('omit-extended-schedule-writes',
         'schedule_stored:u32 = call(x_workspace,current_at,next_word) {"function":"sha256_write_le32"}',
         'schedule_stored:u32 = const() {"value":0}', SIZES),
        ('lose-high-bit-in-round-arithmetic', 'round_mask:u64 = const() {"value":4294967295}',
         'round_mask:u64 = const() {"value":2147483647}', SIZES),
        ('write-before-shape-refusal', '  zero_index:usize = const() {"value":0}',
         '  premature_at:usize = const() {"value":0}\n'
         '  premature_value:u8 = const() {"value":1}\n'
         '  _ = buffer.store(workspace,premature_at,premature_value)\n'
         '  zero_index:usize = const() {"value":0}', (65, 32, 256)),
    ])
    assert len(rows) == len({row[0] for row in rows}) == 28
    for name, old, new, lengths in rows:
        assert source.count(old) == 1 and old != new, name
        assert len(lengths) == 3 and all(0 <= size <= MASK64 for size in lengths)
    return rows


def control_case(seed, name, lengths):
    state = struct.pack('<8I', 0x01234567, 0x89abcdef, 0xfedcba98, 0x76543210,
                        0x80000001, 0x7ffffffe, 0xffffffff, 0x13579bdf)
    return dict(name=name, kind='compiled-control', lengths=lengths,
        before=[bytes((index * 37 + 19) & 255 for index in range(64)), state, b'\xff' * 256],
        replay_of=None, prior_state_of=None, message=None, block_index=None)


def inventory(seed):
    return dict(schema='heptakernel.sha256-compress-cases.v1',
        oracle=dict(primes=list(PRIMES), round_constants=list(K), initial_words=list(IV),
            constants_derived_with_exact_integer_roots=True),
        messages=[dict(name=name, message_hex=message.hex(), padded_hex=padded(message).hex(),
            hashlib_sha256=hashlib.sha256(message).hexdigest(), compression_calls=len(padded(message)) // 64)
            for name, message in messages(seed)],
        guarded=[dict(name=row['name'], kind=row['kind'], lengths=list(row['lengths']),
            replay_of=row['replay_of'], prior_state_of=row['prior_state_of'],
            message=row['message'], block_index=row['block_index'],
            before_sha256=[sha(raw) for raw in row['before']]) for row in planned_cases(seed)],
        protected_bad_shapes=[list(row) for row in shape_cases()],
        compiled_controls=[dict(name=name, lengths=list(lengths),
            before_sha256=[sha(raw) for raw in control_case(seed, name, lengths)['before']])
            for name, _, _, lengths in controls()])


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
    """Static local import closure, independent of ambient imported modules."""
    paths = {Path(__file__).resolve(), *native.source_paths()}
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


def message_digest_rows(seed, outputs):
    result = []
    for name, message in messages(seed):
        count = len(padded(message)) // 64
        last = f'message-{name}-block-{count - 1}'
        state = outputs[last][1]
        digest = digest_from_state(state)
        expected = hashlib.sha256(message).hexdigest()
        assert digest == expected
        result.append(dict(name=name, bytes=len(message), compression_calls=count,
            last_call=last, final_state_hex=state.hex(), actual_sha256=digest,
            hashlib_sha256=expected))
    assert len(result) == 26 and sum(row['compression_calls'] for row in result) == 166
    return result


def verify_saved(path):
    """Regenerate the seed inventory and replay every complete saved root, without native calls."""
    path = Path(path); seed = path.with_name('seed.bin').read_bytes()
    assert len(seed) == 32
    assert json.loads(path.with_name('case-inventory.json').read_bytes()) == inventory(seed)
    planned = {row['name']: row for row in planned_cases(seed)}
    variants = {name: control_case(seed, name, lengths) for name, _, _, lengths in controls()}
    assert not (set(planned) & set(variants)) and len(variants) == 28
    expected_order = list(planned) + list(variants)
    seen, outputs = [], {}
    expected_attempts = []
    ordinary = rejected = replayed = message_blocks = altered = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            name = row['name']; assert name not in seen; seen.append(name)
            case = variants[name] if row['compiled_control'] else planned[name]
            for field in ('kind', 'replay_of', 'prior_state_of', 'message', 'block_index'):
                assert row[field] == case[field]
            assert tuple(row['lengths']) == tuple(case['lengths'])
            before_guarded = [bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded = [bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded) == len(after_guarded) == 3
            for raw, size in zip(before_guarded + after_guarded, SIZES * 2, strict=True):
                assert len(raw) == size + 64
                assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
            before = [raw[32:-32] for raw in before_guarded]
            assert before == case['before']
            if case['replay_of'] is not None:
                assert outputs[case['replay_of']] == before
                replayed += 1
            if case['prior_state_of'] is not None:
                assert outputs[case['prior_state_of']][1] == before[1]
            wanted, expected = prediction(before, row['lengths'])
            assert row['expected_result'] == wanted
            ranges = row['allocation_ranges']
            assert len(ranges) == 3 and ranges == sorted(ranges)
            assert all(first[1] <= second[0] for first, second in zip(ranges, ranges[1:]))
            assert sorted((address - 32, address + size + 32)
                          for address, size in zip(row['addresses'], SIZES, strict=True)) == [
                              tuple(interval) for interval in ranges]
            equal = row['actual'] == wanted and after_guarded == [Root.guarded(raw) for raw in expected]
            assert equal is not row['compiled_control']
            attempt = {field: row[field] for field in ('name', 'lengths', 'kind', 'replay_of',
                'prior_state_of', 'message', 'block_index', 'expected_result', 'compiled_control')}
            expected_attempts.extend((dict(attempt, stage='before_call'),
                dict(attempt, stage='returned', actual=row['actual'],
                     output_sha256=[sha(raw) for raw in after_guarded])))
            assert before_guarded[0] == after_guarded[0], 'read-only message root changed'
            if row['compiled_control']:
                altered += 1
            else:
                ordinary += 1
                rejected += tuple(row['lengths']) != SIZES
                message_blocks += case['kind'] == 'message-block'
                outputs[name] = [raw[32:-32] for raw in after_guarded]
    assert seen == expected_order
    saved_attempts = [json.loads(line) for line in path.with_name('attempts.jsonl').read_text().splitlines()]
    assert saved_attempts == expected_attempts
    digests = message_digest_rows(seed, outputs)
    assert json.loads(path.with_name('message-digests.json').read_bytes()) == digests
    return dict(guarded_original_calls=ordinary, guarded_shape_refusals=rejected,
        state_replays=replayed, message_compression_calls=message_blocks,
        complete_message_digests=len(digests), compiled_control_calls=altered,
        exact_seeded_inventory_replayed=True, complete_guarded_roots_replayed=True,
        every_schedule_word_replayed=True, actual_previous_state_links_replayed=True,
        native_calls_added=0)


def protected_shapes(function, output):
    """Run all 15 malformed shapes against three inaccessible payload pages."""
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
            assert libc.mprotect(base, 3 * page, 0) == 0
            for lengths in shape_cases():
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(lengths=lengths, stage='before_call')) + '\n')
                result = int(function(*(value for pointer, size in zip(pointers, lengths, strict=True)
                                        for value in (pointer, size))))
                assert result == SHAPE_ERROR
                row = dict(lengths=list(lengths), result=result)
                rows.append(row)
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(row, stage='returned')) + '\n')
            assert libc.mprotect(base, 3 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
            send(dict(status='PASS', native_calls=len(rows), cases=rows,
                separate_payload_pages=True, all_payload_pointers_inaccessible=True,
                valid_inaccessible_roots_qualified=False))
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
    (output / 'protected-child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == 0, (status, raw)
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 15
    assert [tuple(row['lengths']) for row in result['cases']] == shape_cases()
    assert all(row['result'] == SHAPE_ERROR for row in result['cases'])
    native.write_json(output / 'protected-shapes.json', result)
    assert json.loads((output / 'protected-shapes.json').read_bytes()) == result
    assert json.loads((output / 'protected-child.stdout').read_bytes()) == result
    attempts = [json.loads(line) for line in (output / 'protected-attempts.jsonl').read_text().splitlines()]
    expected_attempts = []
    for row in result['cases']:
        expected_attempts.extend((dict(lengths=row['lengths'], stage='before_call'),
                                  dict(row, stage='returned')))
    assert attempts == expected_attempts
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.native_report = args.native_report.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.sha256-compress-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        full_linux_acceptance='HOLD', privileged_operations=False,
        security_certification_claimed=False, constant_time_verified=False,
        padding_and_digest_encoding_performed_by_host=True,
        production_compression_performed_by_native_caller=True,
        external_provider_calls=0, attempted_guarded_calls=0,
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
        for name in ('ld', 'nm'):
            path = shutil.which(name); assert path is not None, name
            tools[name] = identity(Path(path).resolve())
        tools['python'] = identity(Path(sys.executable).resolve())
        tools['python_hashlib'] = identity(Path(hashlib.__file__).resolve())
        module_bindings = dict(math=module_tool_identity(math))
        tools['python_math'] = module_bindings['math']['file']
        backend_name = type(hashlib.sha256()).__module__
        backend = sys.modules[backend_name]
        module_bindings['hashlib_backend'] = module_tool_identity(backend)
        tools['hashlib_backend'] = module_bindings['hashlib_backend']['file']
        report['module_bindings'] = module_bindings
        report['tools'] = tools
        report['python_runtime'] = dict(version=sys.version, hashlib_backend_module=backend_name)
        report['oracle'] = dict(constant_source='exact integer roots of the first 64 primes',
            round_constants_copied_from_production=False, float_root_operations=0,
            all_schedule_words_compared=True, primes=list(PRIMES),
            round_constants=list(K), initial_words=list(IV))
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
        def link_control(caller, destination):
            paths, hashes = [Path(caller['path'])], [caller['object_sha256']]
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            return dict(library=identity(destination),
                        text_binding=native.text_bindings({native.EXPORT: caller}, destination))
        original_library, original_function, reread_original = load_function(built['shared_library']['path'])
        retained_libraries = [(original_library, reread_original)]
        seed = secrets.token_bytes(32); (output / 'seed.bin').write_bytes(seed)
        report['seed'] = identity(output / 'seed.bin')
        native.write_json(output / 'case-inventory.json', inventory(seed))
        report['case_inventory'] = identity(output / 'case-inventory.json')
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb',
                              compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(case, *, chosen=None, expect_difference=False):
            label, before, lengths = case['name'], case['before'], case['lengths']
            roots = [Root(raw) for raw in before]
            addresses = [root.pointer for root in roots]
            ranges = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner))
                            for root in roots)
            assert all(first[1] <= second[0] for first, second in zip(ranges, ranges[1:]))
            wanted, expected = prediction(before, lengths)
            attempt = dict(name=label, lengths=list(lengths), kind=case['kind'],
                replay_of=case['replay_of'], prior_state_of=case['prior_state_of'],
                message=case['message'], block_index=case['block_index'],
                expected_result=wanted, compiled_control=expect_difference)
            before_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='before_call'))
            call = original_function if chosen is None else chosen
            result = int(call(*(value for root, size in zip(roots, lengths, strict=True)
                                for value in (root.pointer, size))))
            after_guarded = [root.owner.raw for root in roots]
            journal(dict(attempt, stage='returned', actual=result,
                         output_sha256=[sha(raw) for raw in after_guarded]))
            row = dict(attempt, addresses=addresses, allocation_ranges=ranges, actual=result,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode()); trace.flush()
            actual = [root.read() for root in roots]
            assert actual[0] == before[0], (label, 'read-only message changed')
            equal = result == wanted and actual == expected
            assert equal is not expect_difference, (label, result, wanted)
            if expect_difference:
                report['compiled_control_calls'] += 1
                return dict(name=label, detected=True, normal_return=True, actual=result,
                    expected=wanted, guards_unchanged=True,
                    actual_root_sha256=[sha(raw) for raw in actual],
                    expected_root_sha256=[sha(raw) for raw in expected])
            report['cases'].append(dict(name=label, kind=case['kind'], result=result,
                lengths=list(lengths), replay_of=case['replay_of'],
                prior_state_of=case['prior_state_of'], complete_root_bytes_compared=352,
                guard_bytes_compared=192))
            return actual
        outputs = {}
        for case in planned_cases(seed):
            if case['replay_of'] is not None:
                assert case['before'] == outputs[case['replay_of']]
                case['before'] = outputs[case['replay_of']]
            if case['prior_state_of'] is not None:
                state = outputs[case['prior_state_of']][1]
                assert case['before'][1] == state
                case['before'][1] = state
            report['attempted_guarded_calls'] += 1
            outputs[case['name']] = execute(case)
        assert len(report['cases']) == report['attempted_guarded_calls'] == 389
        digests = message_digest_rows(seed, outputs)
        native.write_json(output / 'message-digests.json', digests)
        report['message_digests'] = identity(output / 'message-digests.json')
        report['protected_shapes'] = protected_shapes(original_function, output)
        report['compiled_controls'] = []
        source = native.SOURCE.read_bytes()
        for index, (label, old, new, lengths) in enumerate(controls()):
            print(json.dumps(dict(stage='compile-normal-return-control', index=index, name=label)), flush=True)
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, label
            changed = source.replace(old, new, 1)
            directory = output / f'control-{index}'; directory.mkdir()
            compiled = native.unified.strict.compile_twice(
                Path(built['compilers']['disjoint']['path']), directory, 'control', changed)
            assert compiled['abi'] == built['caller']['abi']
            linked = link_control(compiled, directory / 'control.so')
            library, function, reread = load_function(linked['library']['path'])
            retained_libraries.append((library, reread))
            report['attempted_control_calls'] += 1
            result = execute(control_case(seed, label, lengths), chosen=function, expect_difference=True)
            report['compiled_controls'].append(dict(result, native=compiled, linked=linked,
                source_change=dict(before=old.decode(), after=new.decode())))
        trace.close(); trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert replay['guarded_original_calls'] == 389 and replay['guarded_shape_refusals'] == 15
        assert replay['state_replays'] == 16 and replay['message_compression_calls'] == 166
        assert replay['complete_message_digests'] == 26
        assert replay['compiled_control_calls'] == report['compiled_control_calls'] == len(controls()) == 28
        assert report['attempted_control_calls'] == 28
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        for library, check_loaded in retained_libraries:
            check_loaded()
        for row, (label, old, new, lengths) in zip(report['compiled_controls'], controls(), strict=True):
            assert row['name'] == label
            assert row['source_change'] == dict(before=old, after=new)
            compiled = row['native']; path = Path(compiled['path'])
            raw = path.read_bytes()
            assert identity(row['linked']['library']['path']) == row['linked']['library']
            assert sha(raw) == compiled['object_sha256']
            assert path.with_suffix('.hepta').read_bytes() == source.replace(old.encode(), new.encode(), 1)
            assert sha(path.with_suffix('.hepta').read_bytes()) == compiled['source_sha256']
            assert compiled['compiler_sha256'] == built['compilers']['disjoint']['sha256']
            assert compiled['empty_PATH_identical_compiles'] == 2
            assert native.abi_records(path) == compiled['abi'] == built['caller']['abi']
            section = elf(raw)['sections']['.text']['data']
            assert (len(section), sha(section)) == (compiled['text_bytes'], compiled['text_sha256'])
            assert native.text_bindings({native.EXPORT: compiled},
                row['linked']['library']['path']) == row['linked']['text_binding']
            receipts = {}
            for generation in range(2):
                stdout = path.with_name(f'control.compile-{generation}.stdout')
                stderr = path.with_name(f'control.compile-{generation}.stderr')
                assert stdout.read_bytes() == raw and stderr.read_bytes() == b''
                receipts[stdout.name] = identity(stdout)
                receipts[stderr.name] = identity(stderr)
            row['compilation_receipts'] = receipts
        assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        assert module_tool_identity(math) == module_bindings['math']
        assert module_tool_identity(backend) == module_bindings['hashlib_backend']
        for row in tools.values():
            assert identity(row['path']) == row
        for row in commands:
            assert identity(row['stdout']['path']) == row['stdout']
            assert identity(row['stderr']['path']) == row['stderr']
        assert identity(output / 'seed.bin') == report['seed']
        assert identity(output / 'case-inventory.json') == report['case_inventory']
        assert identity(output / 'message-digests.json') == report['message_digests']
        assert json.loads((output / 'protected-shapes.json').read_bytes()) == report['protected_shapes']
        original_calls = len(report['cases']) + report['protected_shapes']['native_calls']
        control_calls = len(report['compiled_controls'])
        assert original_calls == 404 and control_calls == 28
        report.update(status='PASS', actual_compression_calls=original_calls,
            guarded_original_calls=389, protected_bad_shape_calls=15,
            successful_guarded_calls=374, guarded_shape_refusals=15,
            arbitrary_state_cases=192, state_replays=16,
            complete_messages=26, message_compression_calls=166,
            compiled_normal_return_controls=control_calls,
            total_native_calls=original_calls + control_calls,
            complete_root_bytes_per_guarded_call=352, guard_bytes_per_guarded_call=192,
            complete_root_bytes_compared=352 * 389, guard_bytes_compared=192 * 389,
            compiled_control_root_bytes_compared=352 * control_calls,
            compiled_control_guard_bytes_compared=192 * control_calls,
            schedule_words_compared_per_success=64,
            independent_trace_readback=replay, trace=identity(output / 'calls.jsonl.gz'),
            attempts=identity(output / 'attempts.jsonl'),
            protected_trace=identity(output / 'protected-shapes.json'),
            protected_attempts=identity(output / 'protected-attempts.jsonl'),
            protected_child_stdout=identity(output / 'protected-child.stdout'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiled_controls_not_added_to_production_call_count=True,
            original_ordinary_gate_admitted=True, control_gate_admission_claimed=False,
            no_external_imports_or_relocations=True, internal_helper_calls_present=True,
            standalone_stack=built['stack'], kernel_integration_qualified=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if trace is not None:
            trace.close()
        native.write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_compression_calls',
        'guarded_original_calls', 'protected_bad_shape_calls', 'compiled_normal_return_controls',
        'total_native_calls', 'complete_messages', 'message_compression_calls',
        'guest_executions', 'runtime_qualified', 'full_linux_acceptance')}))


if __name__ == '__main__':
    main()
