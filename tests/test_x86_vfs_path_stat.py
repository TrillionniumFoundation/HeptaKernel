#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite ordinary-array qualification of resident pathname stat/lstat.

The path/namespace/interval/struct-stat model below is test-owned. Canonical
FD/OFD/inode and execution-pin rules explicitly reuse the existing independent
Python model; expected results never come from native output. This file uses no
kernel, QMP, protected pages, signal transport or privileged host entry.
"""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Pathname stat verification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
from test_guest_open_truncate_native import Model
from test_x86_vfs_truncate_syscalls import (
    graph_valid, pin_valid, active_writer, layout, state_of, with_word)
from test_x86_vfs_scalar_syscalls import saved
from hia_link_scalar_support import elf

BASE, PAGE_BYTES, STAT_BYTES = 0x600000, 4096, 144
MASK, MAX_CURSOR, HIGH = (1 << 64) - 1, (1 << 63) - 1, 0xaabbccdd00000000
EXPORT = 'native_vfs_path_stat'
DIRTY = bytes((37 * index + 19) % 255 + 1 for index in range(PAGE_BYTES))


def word(data, at):
    return struct.unpack_from('<Q', data, at)[0]


def signed(value):
    return value if value < 1 << 63 else value - (1 << 64)


def catalog(records=((1, b'alpha'), (2, b'beta'))):
    assert len(records) == 2
    return b''.join(struct.pack('<QQ', inode, len(name)) +
                    bytes(name).ljust(32, b'\0') for inode, name in records)


def request(nr=4, path=BASE + 256, output=BASE + 17, namespace=None, seed=0):
    result = bytearray(saved(nr, path, output, seed))
    for at in range(0, 128, 8):
        if at not in (0, 24, 32):
            struct.pack_into('<Q', result, at, (0x8135000000000000 ^
                             ((seed + 1) * 0x102030405 + at)) & MASK)
    return bytes(result) + (catalog() if namespace is None else namespace)


def capture_name(user, pointer):
    """Capture by mathematical array indices, never by native addresses."""
    if not BASE <= pointer < BASE + PAGE_BYTES:
        return -14, None
    begin = pointer - BASE
    for index in range(64):
        if begin + index >= PAGE_BYTES:
            return -14, None
        if user[begin + index] == 0:
            return (0, bytes(user[begin:begin + index])) if index else (-2, None)
    return -36, None


def namespace_rows(raw):
    rows = []
    for at in (0, 48):
        inode, length = struct.unpack_from('<QQ', raw, at)
        name = raw[at + 16:at + 48]
        if not (1 <= inode <= 2 and 1 <= length <= 31):
            return None
        if any(value in (0, 47) for value in name[:length]) or any(name[length:]):
            return None
        rows.append((inode, bytes(name[:length])))
    return None if rows[0][1] == rows[1][1] else rows


def stat_bytes(inode, size):
    """Explicit x86-64 field widths, independent of native packing code."""
    result = bytearray(STAT_BYTES)
    for offset, value in ((0, 1), (8, inode), (16, 1), (40, 0),
                          (48, size), (56, PAGE_BYTES), (64, 8)):
        struct.pack_into('<Q', result, offset, value)
    struct.pack_into('<I', result, 24, 0o100600)
    return bytes(result)


def expected(q, user, state):
    before = (bytes(q), bytes(user), bytes(state))

    def refuse(code, phase):
        return dict(status=code & MASK, signed_status=code, after=before,
                    publication=False, phase=phase)

    if tuple(map(len, before)) != (224, PAGE_BYTES, 9024):
        return refuse(-22, 'shape')
    if word(q, 0) & 0xffffffff not in (4, 6):
        return refuse(-38, 'number')
    path_status, name = capture_name(user, word(q, 24))
    if not graph_valid(state):
        return refuse(-5, 'canonical-graph')
    if path_status:
        return refuse(path_status, 'capture')
    rows = namespace_rows(q[128:])
    if rows is None:
        return refuse(-5, 'namespace')
    component = name[1:] if name.startswith(b'/') else name
    if not component or b'/' in component or component in (b'.', b'..'):
        return refuse(-95, 'component')
    inode = next((inode for inode, entry in rows if entry == component), None)
    if inode is None:
        return refuse(-2, 'lookup')
    if not pin_valid(state) or active_writer(state):
        return refuse(-5, 'execution-pin')
    address = word(q, 32)
    if not BASE <= address <= BASE + PAGE_BYTES - STAT_BYTES:
        return refuse(-14, 'output')
    size = word(state, 768 + 4112 * (inode - 1) + 8)
    offset = address - BASE
    after_user = bytes(user[:offset]) + stat_bytes(inode, size) + bytes(user[offset + STAT_BYTES:])
    return dict(status=0, signed_status=0, after=(before[0], after_user, before[2]),
                publication=True, phase='publish', inode=inode, size=size,
                output_offset=offset, pathname=name.hex())


@dataclass(frozen=True)
class Case:
    group: str
    label: str
    before: tuple[bytes, bytes, bytes]
    known_status: int | None = None
    known_inode: int | None = None


def fixture(group, label, *, name=b'alpha\0', nr=4, offset=256, pointer=None,
            output=BASE + 17, namespace=None, state=None, page=DIRTY,
            known_status=None, known_inode=None, seed=0):
    user = bytearray(page)
    if name is not None and 0 <= offset < len(user):
        count = min(len(name), len(user) - offset)
        user[offset:offset + count] = name[:count]
    pointer = BASE + offset if pointer is None else pointer
    return Case(group, label,
                (request(nr, pointer, output, namespace, seed), bytes(user),
                 state_of(Model()) if state is None else bytes(state)),
                known_status, known_inode)


def occupied(mask, shared):
    """Pure fixture matching the documented canonical graph, no native open."""
    model = Model()
    for fd in range(8):
        if mask & (1 << fd):
            obj = 0 if shared else fd
            model.fds[fd] = [model.fds[fd][0], obj, bool(fd & 1)]
            if model.ofds[obj][1] is None:
                model.ofds[obj] = [model.ofds[obj][0], obj % 2, 17 + 19 * obj,
                                  1 + obj % 3, 1024 if obj % 2 else 0, 0]
            model.ofds[obj][5] += 1
    return model


def cases():
    normal = state_of(Model())
    live = state_of(layout())
    for size in range(4097):
        model = Model()
        for inode in model.inodes:
            inode[1] = size
        state = state_of(model)
        for nr in (4, 6):
            for inode, name in ((1, b'alpha\0'), (2, b'/beta\0')):
                yield fixture('all-resident-sizes', f'{nr}-{inode}-{size}', nr=HIGH | nr,
                              name=name, state=state, output=BASE + size % 3953,
                              known_status=0, known_inode=inode, seed=size)

    for mask in range(256):
        for shared in (False, True):
            state = state_of(occupied(mask, shared))
            for nr, inode, name in ((4, 1, b'alpha\0'), (6, 2, b'beta\0')):
                yield fixture('descriptor-occupancy', f'{mask}-{int(shared)}-{nr}',
                              state=state, nr=nr, name=name, known_status=0,
                              known_inode=inode, seed=mask)

    for shared in (False, True):
        for generation in (MASK - 1, MASK):
            model = occupied(255, shared)
            for row in model.fds:
                row[0] = generation
            for row in model.ofds:
                row[0] = generation
                if row[1] is not None:
                    row[2] = MAX_CURSOR
            for row in model.inodes:
                row[0] = generation
            state = state_of(model, epoch=MASK)
            for nr in (4, 6):
                yield fixture('observation-does-not-reserve', f'{shared}-{generation}-{nr}',
                              nr=nr, state=state, known_status=0, known_inode=1)

    variants = [
        (((1, b'alpha'), (2, b'beta')), b'alpha\0', 1),
        (((2, b'alpha'), (1, b'beta')), b'/alpha\0', 2),
        (((1, b'alpha'), (1, b'beta')), b'beta\0', 1),
        (((2, b'alpha'), (2, b'beta')), b'/beta\0', 2),
        (((1, b'x'), (2, b'y' * 31)), b'y' * 31 + b'\0', 2),
        (((1, b'...'), (2, b'omega')), b'...\0', 1),
        (((1, b'alpha'), (2, b'alphab')), b'alphab\0', 2),
        (((1, b'\x80\xfe'), (2, b'\x01\xff')), b'/\x80\xfe\0', 1),
    ]
    for index, (rows, name, inode) in enumerate(variants):
        for nr in (4, 6, HIGH | 4, HIGH | 6):
            yield fixture('namespace-selections', f'{index}-{nr}', nr=nr,
                          namespace=catalog(rows), name=name,
                          known_status=0, known_inode=inode, seed=index)

    names = [(b'\0', -2), (b'missing\0', -2), (b'Alpha\0', -2),
             (b'alph\0', -2), (b'alphab\0', -2), (b'/\0', -95),
             (b'//alpha\0', -95), (b'alpha/\0', -95),
             (b'alpha/beta\0', -95), (b'.\0', -95), (b'..\0', -95),
             (b'/.\0', -95), (b'/..\0', -95), (b'x' * 31 + b'\0', -2),
             (b'x' * 32 + b'\0', -2), (b'x' * 63 + b'\0', -2),
             (b'x' * 64 + b'\0', -36)]
    for index, (name, status) in enumerate(names):
        for nr in (4, 6):
            yield fixture('component-and-capture', f'{index}-{nr}', nr=nr, name=name,
                          known_status=status)
    for name in (b'.', b'..'):
        yield fixture('reserved-catalog-name', name.hex(), namespace=catalog(((1, name), (2, b'z'))),
                      name=name + b'\0', known_status=-95)

    for pointer in (0, BASE - 1, BASE + 4096, HIGH | BASE, 1 << 47, 1 << 63, MASK):
        yield fixture('path-address', str(pointer), pointer=pointer, known_status=-14)
    for offset, name, status, inode in (
            (0, b'alpha\0', 0, 1), (4090, b'alpha\0', 0, 1),
            (4091, b'beta\0', 0, 2), (4092, b'beta\0', -14, None),
            (4095, b'\0', -2, None), (4095, b'x', -14, None),
            (4032, b'x' * 64, -36, None), (4033, b'x' * 63, -14, None),
            (4032, b'x' * 63 + b'\0', -2, None),
            (4031, b'x' * 64 + b'\0', -36, None)):
        yield fixture('page-capture-boundaries', f'{offset}-{len(name)}-{status}',
                      offset=offset, name=name, known_status=status, known_inode=inode)

    for address in (BASE, BASE + 1, BASE + 17, BASE + 3951, BASE + 3952,
                    0, BASE - 1, BASE + 3953, BASE + 4095, BASE + 4096,
                    HIGH | BASE, 1 << 47, 1 << 63, MASK):
        for nr in (4, 6):
            status = 0 if BASE <= address <= BASE + 3952 else -14
            yield fixture('output-interval', f'{nr}-{address}', nr=nr, output=address,
                          known_status=status, known_inode=1 if status == 0 else None)
    for offset, out in ((0, 0), (17, 17), (17, 18), (100, 0), (100, 99),
                        (100, 105), (100, 106), (144, 0), (143, 0),
                        (3952, 3952), (4090, 3952)):
        for nr in (4, 6):
            yield fixture('overlapping-path-output', f'{nr}-{offset}-{out}', nr=nr,
                          offset=offset, output=BASE + out, known_status=0, known_inode=1)

    for nr in (0, 1, 2, 3, 5, 7, 262, HIGH | 262, (1 << 30) | 4, MASK):
        yield fixture('unsupported-number', str(nr), nr=nr, pointer=0, output=0,
                      known_status=-38)

    base_catalog = catalog()
    for row in (0, 48):
        for field, values in ((0, (0, 3, MASK)), (8, (0, 32, MASK))):
            for value in values:
                bad = with_word(base_catalog, row + field, value)
                yield fixture('namespace-admission', f'{row}-{field}-{value}',
                              namespace=bad, known_status=-5)
        for within, value in ((16, 0), (16, 47), (47, 1)):
            bad = bytearray(base_catalog)
            bad[row + within] = value
            yield fixture('namespace-admission', f'{row}-byte-{within}-{value}',
                          namespace=bytes(bad), known_status=-5)
    yield fixture('namespace-admission', 'duplicate-name',
                  namespace=catalog(((1, b'alpha'), (2, b'alpha'))), known_status=-5)

    graph_errors = ((0, 99), (8, 9), (16, 0), (24, 1), (256, 99), (264, 2),
                    (384, 0), (392, 3), (400, 1 << 63), (408, 0),
                    (408, 4), (416, 1), (424, 0), (424, 3),
                    (776, 4097), (4888, 4097))
    for at, value in graph_errors:
        yield fixture('canonical-graph-admission', f'{at}-{value}',
                      state=with_word(live, at, value), known_status=-5)
    for at, value in ((8992, 0), (9000, 0), (9008, 3), (9016, 1)):
        yield fixture('execution-pin-admission', f'{at}-{value}',
                      state=with_word(normal, at, value), known_status=-5)
    for active in (0, 1, 2):
        for mode in (1, 2, 3):
            state = state_of(layout(mode=mode), active=active)
            status = -5 if active == 1 and mode & 2 else 0
            for name in (b'alpha\0', b'beta\0'):
                yield fixture('execution-pin-writer', f'{active}-{mode}-{name.hex()}',
                              state=state, name=name, known_status=status)

    bad_graph = with_word(live, 424, 0)
    bad_namespace = with_word(base_catalog, 0, 3)
    bad_pin = with_word(normal, 9000, 0)
    pairs = [
        dict(label='number-before-later', nr=262, pointer=0, state=bad_graph, known_status=-38),
        dict(label='graph-before-capture', pointer=0, state=bad_graph, known_status=-5),
        dict(label='capture-before-namespace', pointer=0, namespace=bad_namespace, known_status=-14),
        dict(label='long-before-namespace', name=b'x' * 64, namespace=bad_namespace, known_status=-36),
        dict(label='empty-before-namespace', name=b'\0', namespace=bad_namespace, known_status=-2),
        dict(label='namespace-before-component', name=b'alpha/beta\0', namespace=bad_namespace, known_status=-5),
        dict(label='namespace-before-missing', name=b'missing\0', namespace=bad_namespace, known_status=-5),
        dict(label='missing-before-pin-output', name=b'missing\0', state=bad_pin, output=0, known_status=-2),
        dict(label='component-before-pin-output', name=b'..\0', state=bad_pin, output=0, known_status=-95),
        dict(label='pin-before-output', state=bad_pin, output=0, known_status=-5),
    ]
    for options in pairs:
        yield fixture('paired-error-order', **options)
    shape_base = fixture('shape', 'base', nr=262, pointer=0, state=bad_graph)
    for root, lengths in ((0, (0, 1, 127, 128, 223, 225)),
                          (1, (0, 1, 4095, 4097)),
                          (2, (0, 1, 8992, 9023, 9025))):
        for length in lengths:
            values = list(shape_base.before)
            values[root] = values[root][:length].ljust(length, b'Q')
            yield Case('exact-root-shapes', f'{root}-{length}', tuple(values), -22)

    rng = random.Random(0x5041544853544154)
    for lifetime in range(8):
        model = Model()
        for step in range(32):
            op = rng.choice((0, 0, 1, 2, 3, 4, 8))
            if op == 0:
                model.operate(op, rng.choice((1, 2)), rng.choice((1, 2, 3)),
                              rng.choice((0, 1024)), rng.randrange(2))
            elif op in (1, 2):
                model.operate(op, rng.randrange(8))
            elif op == 8:
                model.operate(op, rng.randrange(8), rng.choice((0, 1, 31, 4095, 4096)))
            else:
                count = rng.choice((0, 1, 5, 17))
                model.operate(op, rng.randrange(8), count, user=bytes([step + 1]) * count)
            state = state_of(model)
            assert graph_valid(state) and pin_valid(state) and not active_writer(state)
            for nr, inode, name in ((4, 1, b'alpha\0'), (4, 2, b'beta\0'),
                                   (6, 1, b'/alpha\0'), (6, 2, b'/beta\0')):
                yield fixture('pure-observational-histories', f'{lifetime}-{step}-{nr}-{inode}',
                              nr=nr, name=name, state=state, known_status=0,
                              known_inode=inode, seed=step + lifetime * 32)


def pure_preflight():
    counts, statuses, phases = Counter(), Counter(), Counter()
    known = 0
    for case in cases():
        result = expected(*case.before)
        if case.known_status is not None:
            assert result['signed_status'] == case.known_status, (case.label, result)
            known += 1
        if case.known_inode is not None:
            assert result.get('inode') == case.known_inode, (case.label, result)
        q, user, state = case.before
        aq, au, ast = result['after']
        assert aq == q and ast == state
        if result['signed_status']:
            assert au == user and not result['publication']
        else:
            offset = result['output_offset']
            raw = au[offset:offset + STAT_BYTES]
            assert len(au) == len(user)
            assert au[:offset] == user[:offset] and au[offset + STAT_BYTES:] == user[offset + STAT_BYTES:]
            assert struct.unpack_from('<QQQIIIIQqqq', raw) == (
                1, result['inode'], 1, 0o100600, 0, 0, 0, 0, result['size'], 4096, 8)
            assert raw[72:] == bytes(72)
        counts[case.group] += 1
        statuses[str(result['signed_status'])] += 1
        phases[result['phase']] += 1
    assert set(statuses) == {'0', '-2', '-5', '-14', '-22', '-36', '-38', '-95'}
    return dict(status='PASS', model_cases=sum(counts.values()), a_priori_status_assertions=known,
                groups=dict(counts), signed_status_counts=dict(statuses), phases=dict(phases),
                native_calls=0, guest_boots=0, actual_syscalls=0)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.new')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


def load_library(library, object_path):
    object_data = Path(object_path).read_bytes()
    library_data = Path(library).read_bytes()
    object_elf, linked_elf = elf(object_data), elf(library_data)
    object_text = object_elf['sections']['.text']['data']
    section = linked_elf['sections']['.text']
    assert section['data'] == object_text, 'link changed ordinary native text'
    loaded = C.CDLL(str(Path(library).resolve()))
    function = getattr(loaded, EXPORT)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint64
    function.library = loaded
    address = C.cast(function, C.c_void_p).value
    text_address = address - linked_elf['symbols'][EXPORT]['value'] + section['address']
    assert C.string_at(text_address, len(object_text)) == object_text
    function.loaded_text = (text_address, object_text)
    return function, dict(object=identity(object_path), shared_library=identity(library),
                          text_bytes=len(object_text), text_sha256=sha(object_text),
                          object_linked_loaded_text_equal=True)


def invoke(function, before):
    arrays, canaries = [], []
    for index, value in enumerate(before):
        prefix, suffix = bytes([0x91 + index]) * 32, bytes([0xa1 + index]) * 32
        arrays.append(C.create_string_buffer(prefix + value + suffix, len(value) + 64))
        canaries.extend((prefix, suffix))
    arguments = [part for array, value in zip(arrays, before)
                 for part in (C.addressof(array) + 32, len(value))]
    status = int(function(*arguments))
    after, observed_canaries = [], []
    for array, value in zip(arrays, before):
        after.append(array.raw[32:32 + len(value)])
        observed_canaries.extend((array.raw[:32], array.raw[32 + len(value):]))
    return status, tuple(after), tuple(canaries), tuple(observed_canaries)


def native_campaign(function, trace):
    groups, statuses, phases = Counter(), Counter(), Counter()
    root_bytes = canary_bytes = publications = refused = 0
    for index, case in enumerate(cases()):
        wanted = expected(*case.before)
        raw, after, before_canaries, after_canaries = invoke(function, case.before)
        record = dict(index=index, group=case.group, label=case.label,
                      known_signed_status=case.known_status, known_inode=case.known_inode,
                      before=[value.hex() for value in case.before],
                      after=[value.hex() for value in after], raw_return=raw,
                      signed_return=signed(raw), expected_raw_return=wanted['status'],
                      expected_phase=wanted['phase'],
                      canaries_before=[value.hex() for value in before_canaries],
                      canaries_after=[value.hex() for value in after_canaries],
                      root_bytes_compared=sum(map(len, case.before)), canary_bytes_compared=192)
        trace.write(json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n')
        assert raw == wanted['status'], (case.group, case.label, signed(raw), wanted['signed_status'])
        assert before_canaries == after_canaries, (case.group, case.label, 'canary changed')
        for root, (observed, expected_root) in enumerate(zip(after, wanted['after'])):
            assert observed == expected_root, (case.group, case.label, 'root', root,
                next((at for at, (a, b) in enumerate(zip(observed, expected_root)) if a != b), None))
        assert after[0] == case.before[0] and after[2] == case.before[2]
        if raw:
            assert after[1] == case.before[1]
            refused += 1
        else:
            publications += 1
        root_bytes += sum(map(len, case.before))
        canary_bytes += sum(map(len, before_canaries))
        groups[case.group] += 1
        statuses[str(signed(raw))] += 1
        phases[wanted['phase']] += 1
    return dict(status='PASS', native_calls=sum(groups.values()), publications=publications,
                refusals=refused, groups=dict(groups), signed_status_counts=dict(statuses),
                phases=dict(phases), exact_root_bytes_compared=root_bytes,
                canary_bytes_compared=canary_bytes, output_structure_bytes_compared=publications * STAT_BYTES,
                complete_request_user_state_compared=True, all_canaries_retained=True,
                request_and_complete_state_retained=True, all_refusals_preserve_all_roots=True)


def replay_trace(path):
    """Recompute from saved arrays with this oracle; not a second semantic oracle."""
    groups, statuses, phases = Counter(), Counter(), Counter()
    root_bytes = canary_bytes = publications = refused = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for index, line in enumerate(stream):
            row = json.loads(line)
            assert row['index'] == index
            before = tuple(bytes.fromhex(value) for value in row['before'])
            after = tuple(bytes.fromhex(value) for value in row['after'])
            wanted = expected(*before)
            assert row['raw_return'] == row['expected_raw_return'] == wanted['status']
            assert row['signed_return'] == wanted['signed_status']
            if row['known_signed_status'] is not None:
                assert row['signed_return'] == row['known_signed_status']
            if row['known_inode'] is not None:
                assert wanted.get('inode') == row['known_inode']
            assert after == wanted['after']
            assert row['expected_phase'] == wanted['phase']
            assert row['canaries_before'] == row['canaries_after']
            actual_canaries = [bytes.fromhex(value) for value in row['canaries_after']]
            correct_canaries = [value for root in range(3)
                                for value in (bytes([0x91 + root]) * 32, bytes([0xa1 + root]) * 32)]
            assert actual_canaries == correct_canaries
            assert row['root_bytes_compared'] == sum(map(len, before))
            assert row['canary_bytes_compared'] == sum(map(len, actual_canaries)) == 192
            root_bytes += row['root_bytes_compared']
            canary_bytes += row['canary_bytes_compared']
            publications += row['raw_return'] == 0
            refused += row['raw_return'] != 0
            groups[row['group']] += 1
            statuses[str(row['signed_return'])] += 1
            phases[row['expected_phase']] += 1
    return dict(status='PASS', records=sum(groups.values()), groups=dict(groups),
                signed_status_counts=dict(statuses), phases=dict(phases),
                publications=publications, refusals=refused,
                exact_root_bytes_compared=root_bytes, canary_bytes_compared=canary_bytes,
                output_structure_bytes_compared=publications * STAT_BYTES,
                same_oracle_saved_trace_replay=True, additional_native_calls=0)


def input_paths(support):
    paths = (set(support.source_paths()) if support is not None else set()) | {
        Path(__file__).resolve(), ROOT / 'docs/native-vfs-fstat.md'}
    # Preserve every repository Python module loaded by the attributed fixture,
    # linker/parser and frozen build helpers, including transitive pure models.
    for module in tuple(sys.modules.values()):
        raw = getattr(module, '__file__', None)
        if raw:
            path = Path(raw).resolve()
            if path.suffix == '.py' and path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(Path(path).resolve() for path in paths)


def snapshot_inputs(output, paths):
    rows = {}
    for path in paths:
        relative = str(path.relative_to(ROOT))
        rows[relative] = identity(path)
        target = output / 'inputs' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
        assert identity(target)['sha256'] == rows[relative]['sha256']
    return rows


def reread_inputs(output, rows):
    for name, row in rows.items():
        assert identity(row['path']) == row, ('input changed', name)
        archived = identity(output / 'inputs' / name)
        assert archived['bytes'] == row['bytes'] and archived['sha256'] == row['sha256']


def artifact_manifest(output):
    rows = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob('*')) if path.is_file()
            and path.name not in ('report.json', 'artifact-manifest.json')}
    for name, row in rows.items():
        assert identity(output / name) == row
    target = output / 'artifact-manifest.json'
    write_json(target, dict(schema='heptakernel.path-stat-host-artifacts.v1',
                            files=rows, members=len(rows), all_members_reread=True,
                            excludes=['report.json', 'artifact-manifest.json']))
    return identity(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report', type=Path)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--pure-model-only', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-path-stat-host.v1', status='FAIL',
                  output=str(output), export=EXPORT, root_bytes=[224, 4096, 9024],
                  syscalls_modelled=[4, 6], interpreter=identity(Path(sys.executable).resolve()),
                  scope=dict(finite_ordinary_functional_evidence=True, caller_owned_arrays=True,
                             independently_authored_path_and_stat_model=True,
                             attributed_existing_python_graph_and_pin_reference=True,
                             runtime_integrated=False, actual_user_transport=False,
                             guest_boots=0, guest_syscall_entries=0, raw_linux_reference_calls=0,
                             privileged_executions=0, physical_memory_access=False,
                             signal_fault_transport=False, protected_page_tests=False,
                             separate_security_audit=False, full_linux_acceptance='HOLD'))
    trace_path = output / 'calls.jsonl.gz'
    try:
        # Complete authored expectations are checked before loading or invoking
        # the compiled component. They also run in every native qualification.
        report['pure_preflight'] = pure_preflight()
        write_json(output / 'pure-preflight.json', report['pure_preflight'])
        if args.pure_model_only:
            report['source_inputs'] = snapshot_inputs(output, input_paths(None))
            reread_inputs(output, report['source_inputs'])
            report.update(status='PASS', native_calls=0, all_inputs_reread=True)
        else:
            import vfs_path_stat_support as support
            if args.build_report:
                build_path = args.build_report.resolve()
                frozen_bytes = build_path.read_bytes()
                built = support.verify(json.loads(frozen_bytes))
            else:
                assert args.core_compiler and args.views_compiler_dir, (
                    'provide --build-report or --core-compiler and --views-compiler-dir')
                built = support.build(output / 'native', args)
                build_path = Path(built['output']) / 'report.json'
                frozen_bytes = build_path.read_bytes()
            assert built['status'] == 'COMPILED'
            assert support.EXPORT == EXPORT
            report['compiled_build_report'] = identity(build_path)
            report['compiled_build'] = built
            (output / 'frozen-build-report.json').write_bytes(frozen_bytes)
            report['source_inputs'] = snapshot_inputs(output, input_paths(support))
            original_object = Path(built['objects']['path_stat']['path'])
            original_library = Path(built['graph']['linked']['path'])
            report['frozen_native_files'] = dict(object=identity(original_object),
                                                library=identity(original_library))
            copied_object, copied_library = output / 'path-stat.o', output / 'path-stat.so'
            copied_object.write_bytes(original_object.read_bytes())
            copied_library.write_bytes(original_library.read_bytes())
            for copied, name in ((copied_object, 'object'), (copied_library, 'library')):
                assert identity(copied)['sha256'] == report['frozen_native_files'][name]['sha256']
            function, report['executed_native'] = load_library(copied_library, copied_object)
            write_json(output / 'report.json', report)
            with gzip.open(trace_path, 'wt', encoding='utf-8', compresslevel=6) as trace:
                report['campaign'] = native_campaign(function, trace)
            report['trace'] = identity(trace_path)
            report['trace_replay'] = replay_trace(trace_path)
            campaign, replay = report['campaign'], report['trace_replay']
            assert campaign['native_calls'] == replay['records'] == report['pure_preflight']['model_cases']
            for key in ('groups', 'signed_status_counts', 'phases', 'publications', 'refusals',
                        'exact_root_bytes_compared', 'canary_bytes_compared',
                        'output_structure_bytes_compared'):
                assert campaign[key] == replay[key], key
            assert campaign['groups'] == report['pure_preflight']['groups']
            assert campaign['signed_status_counts'] == report['pure_preflight']['signed_status_counts']
            text_address, native_text = function.loaded_text
            assert C.string_at(text_address, len(native_text)) == native_text
            support.verify(built)
            assert identity(build_path) == report['compiled_build_report']
            assert (output / 'frozen-build-report.json').read_bytes() == frozen_bytes
            for name, item in report['frozen_native_files'].items():
                assert identity(item['path']) == item
            assert identity(copied_object) == report['executed_native']['object']
            assert identity(copied_library) == report['executed_native']['shared_library']
            reread_inputs(output, report['source_inputs'])
            report.update(status='PASS', native_calls=campaign['native_calls'],
                          complete_loaded_text_reread=True, all_sources_tools_objects_reread=True,
                          runtime_qualified=False, full_linux_acceptance='HOLD')
        assert identity(report['interpreter']['path']) == report['interpreter']
        report['artifact_manifest'] = artifact_manifest(output)
    except BaseException as error:
        report['error'] = repr(error)
        if trace_path.exists():
            report['partial_trace'] = identity(trace_path)
        raise
    finally:
        write_json(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], native_calls=report['native_calls'],
                          pure_cases=report['pure_preflight']['model_cases'],
                          report=str(output / 'report.json'), full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    main()
