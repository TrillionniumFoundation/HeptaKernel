#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite ordinary-array newfstatat qualification, without kernel execution.

The saved-register, pathname, dirfd, flag and precedence model is authored here.
Canonical object-graph and execution-pin rules, pure file histories and the
ordinary ctypes/canary transport reuse the attributed Python pathname-stat
test. No expected value is obtained from native output. All roots are ordinary
caller-owned byte arrays; no privileged, physical-memory or fault transport is
used. The retained stat format is checked explicitly, not by calling fstat.
"""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
from dataclasses import dataclass
import gzip
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('newfstatat qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_x86_vfs_path_stat as prior
from hia_link_scalar_support import elf

Model, state_of, layout = prior.Model, prior.state_of, prior.layout
graph_valid, pin_valid, active_writer = prior.graph_valid, prior.pin_valid, prior.active_writer
occupied, with_word = prior.occupied, prior.with_word
sha, identity, write_json, invoke = prior.sha, prior.identity, prior.write_json, prior.invoke
BASE, PAGE, STAT = 0x600000, 4096, 144
MASK, HIGH, EMPTY, ALLOWED = (1 << 64) - 1, 0xaabbccdd00000000, 0x1000, 0x7900
FLAG_BITS = (0x100, 0x800, 0x1000, 0x2000, 0x4000)
EXPORT = 'native_vfs_newfstatat'
DIRTY = bytes((index * 37 + 19) % 255 + 1 for index in range(PAGE))
ROOT_PATH_BASE_SOURCE_SHA256 = '3da42e312f657d793c0279b5121a57463341e751254ffa139faf2732f604f03d'
ROOT_PATH_BASE_CASES = 11920
ROOT_PATH_BASE_FIXTURE_SHA256 = 'b454a40f6787fe4d939ca6b80ce44a729f22def5da21a914b9405ffbe6c95b10'
ROOT_PATH_BASE_STATUSES = {'0': 6776, '-14': 103, '-2': 74, '-22': 188, '-5': 124,
                          '-9': 4493, '-38': 11, '-36': 38, '-95': 80, '-20': 33}
ROOT_PATH_DIRFDS = (-100, -101, -1, -2147483648, 0, 1, 7, 8, 2147483647,
                   0x100000000, HIGH, HIGH | 7, HIGH | 0xffffff9c, HIGH | 0xffffffff)
ROOT_PATH_ADDED_GROUP_COUNTS = {
    'root-length-dirfd': 1764, 'root-all-flags': 384, 'root-unknown-flags': 108,
    'root-independent-file-state': 300, 'root-namespace-snapshot': 12,
    'root-namespace-refusal': 19, 'root-output-interval': 32, 'root-output-overlap': 60,
    'root-capture-boundaries': 15, 'root-full-width-path': 7, 'root-canonical-graph': 16,
    'root-execution-pin': 4, 'root-active-writer': 18, 'root-error-precedence': 14,
    'root-other-syntax-refusal': 36, 'root-exact-shapes': 6,
}
ROOT_PATH_ADDED_STATUSES = {'0': 2552, '-22': 117, '-5': 49, '-14': 36,
                           '-36': 4, '-95': 28, '-9': 4, '-20': 4, '-38': 1}


def word(data, at):
    return struct.unpack_from('<Q', data, at)[0]


def signed(value):
    return value if value < 1 << 63 else value - (1 << 64)


def signed32(value):
    value &= 0xffffffff
    return value if value < 1 << 31 else value - (1 << 32)


def catalog(rows=((1, b'alpha'), (2, b'beta'))):
    assert len(rows) == 2
    return b''.join(struct.pack('<QQ', inode, len(name)) + bytes(name).ljust(32, b'\0')
                    for inode, name in rows)


def request(*, nr=262, dirfd=-100, pointer=BASE + 256, output=BASE + 17,
            flags=0, namespace=None, seed=0):
    values = [(0x8153900000000000 ^ (seed + 1) * 0x102030405 ^ at) & MASK
              for at in range(0, 128, 8)]
    for offset, value in ((0, nr), (24, dirfd), (32, pointer), (40, output), (64, flags)):
        values[offset // 8] = value & MASK
    return struct.pack('<16Q', *values) + (catalog() if namespace is None else namespace)


def capture(user, pointer, flags):
    """Mathematical bounded indices; preserve the EMPTY_PATH distinction."""
    if pointer == 0 and flags & EMPTY:
        return 0, b''
    if not BASE <= pointer < BASE + PAGE:
        return -14, None
    begin = pointer - BASE
    for count in range(64):
        if begin + count >= PAGE:
            return -14, None
        if user[begin + count] == 0:
            if count or flags & EMPTY:
                return 0, bytes(user[begin:begin + count])
            return -2, None
    return -36, None


def namespace_rows(raw):
    rows = []
    for offset in (0, 48):
        inode, length = struct.unpack_from('<QQ', raw, offset)
        data = raw[offset + 16:offset + 48]
        if inode not in (1, 2) or not 1 <= length <= 31:
            return None
        if any(value in (0, 47) for value in data[:length]) or any(data[length:]):
            return None
        rows.append((inode, bytes(data[:length])))
    return rows if rows[0][1] != rows[1][1] else None


def descriptor_inode(state, fd):
    if not 0 <= fd < 8:
        return None
    ofd = word(state, fd * 32 + 8)
    return word(state, 384 + (ofd - 1) * 48 + 8) if ofd else None


def stat_bytes(inode, size):
    result = bytearray(STAT)
    for offset, value in ((0, 1), (8, inode), (16, 1), (40, 0),
                          (48, size), (56, PAGE), (64, 8)):
        struct.pack_into('<Q', result, offset, value)
    struct.pack_into('<I', result, 24, 0o100600)
    return bytes(result)


def cwd_stat_bytes():
    """Independent x86-64 field packing for the component-defined resident root."""
    return struct.pack('<QQQIIIIQqqq6q3q',
        1, 3, 2, 0o040755, 0, 0, 0, 0, 96, 4096, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0)


def expected(q, user, state, *, allow_root_paths=True):
    before = tuple(map(bytes, (q, user, state)))

    def refuse(code, phase):
        return dict(status=code & MASK, signed_status=code, after=before,
                    publication=False, phase=phase)

    if tuple(map(len, before)) != (224, PAGE, 9024):
        return refuse(-22, 'shape')
    if word(q, 0) & 0xffffffff != 262:
        return refuse(-38, 'number')
    flags, fd = word(q, 64) & 0xffffffff, signed32(word(q, 24))
    captured, name = capture(user, word(q, 32), flags)
    if not graph_valid(state):
        return refuse(-5, 'canonical-graph')
    fast = captured == 0 and name == b'' and bool(flags & EMPTY) and fd >= 0
    cwd = False
    root_path = False
    if fast:
        inode = descriptor_inode(state, fd)
        if inode is None:
            return refuse(-9, 'empty-descriptor')
    else:
        if flags & ~ALLOWED:
            return refuse(-22, 'flags')
        if captured:
            return refuse(captured, 'capture')
        rows = namespace_rows(q[128:])
        if rows is None:
            return refuse(-5, 'namespace')
        cwd = name == b'' and fd == -100
        if cwd:
            inode = 3
        else:
            absolute = name.startswith(b'/')
            if not absolute and fd != -100:
                if descriptor_inode(state, fd) is None:
                    return refuse(-9, 'relative-descriptor')
                return refuse(-20, 'regular-file-dirfd')
            component = name.lstrip(b'/') if absolute else name
            root_path = allow_root_paths and absolute and not component
            if root_path:
                inode = 3
            else:
                if not component or b'/' in component or component in (b'.', b'..'):
                    return refuse(-95, 'component')
                inode = next((inode for inode, entry in rows if entry == component), None)
                if inode is None:
                    return refuse(-2, 'lookup')
    if not pin_valid(state):
        return refuse(-5, 'execution-pin')
    if active_writer(state):
        return refuse(-5, 'active-writer')
    output = word(q, 40)
    if not BASE <= output <= BASE + PAGE - STAT:
        return refuse(-14, 'output')
    root_metadata = cwd or root_path
    size = 96 if root_metadata else word(state, 768 + 4112 * (inode - 1) + 8)
    offset = output - BASE
    record = cwd_stat_bytes() if root_metadata else stat_bytes(inode, size)
    after_user = user[:offset] + record + user[offset + STAT:]
    return dict(status=0, signed_status=0, after=(before[0], after_user, before[2]),
                publication=True, phase='publish-root-path' if root_path else 'publish-cwd' if cwd
                else 'publish-empty-fd' if fast else 'publish-path',
                inode=inode, size=size, output_offset=offset, fast_empty_descriptor=fast)


@dataclass(frozen=True)
class Case:
    group: str
    label: str
    before: tuple[bytes, bytes, bytes]
    known_status: int | None = None
    known_inode: int | None = None


def fixture(group, label, *, name=b'alpha\0', offset=256, pointer=None,
            state=None, page=DIRTY, known_status=None, known_inode=None, **kwargs):
    user = bytearray(page)
    if name is not None and 0 <= offset < len(user):
        length = min(len(name), len(user) - offset)
        user[offset:offset + length] = name[:length]
    pointer = BASE + offset if pointer is None else pointer
    q = request(pointer=pointer, **kwargs)
    return Case(group, label, (q, bytes(user), state_of(Model()) if state is None else bytes(state)),
                known_status, known_inode)


def accepted_flags():
    return [sum(bit for at, bit in enumerate(FLAG_BITS) if mask & (1 << at)) for mask in range(32)]


def leading_slash_cases(normal, live):
    short_namespace = catalog(((1, b'x'), (2, b'y' * 31)))
    for count in range(2, 64):
        for component, inode in ((b'x', 1), (b'y' * 31, 2)):
            status = 0 if count + len(component) < 64 else -36
            yield fixture('leading-slash-length', f'{count}-{len(component)}',
                name=b'/' * count + component + b'\0', namespace=short_namespace,
                dirfd=HIGH | 0xffffffff, flags=ALLOWED, state=normal,
                known_status=status, known_inode=inode if status == 0 else None)

    fds = (-100, -101, -1, -2147483648, 0, 1, 7, 8, 2147483647, 0x100000000,
           HIGH, HIGH | 7, HIGH | 0xffffff9c, HIGH | 0xffffffff)
    for fd in fds:
        for name, status, inode in ((b'//alpha\0', 0, 1), (b'///beta\0', 0, 2),
                                    (b'//missing\0', -2, None)):
            yield fixture('leading-slash-dirfd', f'{fd}-{name.hex()}', name=name,
                dirfd=fd, nr=HIGH | 262, flags=HIGH | ALLOWED, state=live,
                known_status=status, known_inode=inode)

    for name in (b'/', b'//', b'/' * 63, b'//.', b'///..', b'//alpha/',
                 b'///alpha/beta', b'//alpha//beta'):
        for fd in (-100, -1, 0):
            root_path = not name.strip(b'/')
            yield fixture('leading-slash-component-refusals', f'{fd}-{name.hex()}',
                name=name + b'\0', dirfd=fd, flags=EMPTY, state=live,
                known_status=0 if root_path else -95, known_inode=3 if root_path else None)
    for fd, status in ((-100, -95), (-1, -9), (0, -20)):
        yield fixture('leading-slash-relative-unchanged', str(fd), name=b'alpha//beta\0',
            dirfd=fd, flags=ALLOWED, state=live, known_status=status)

    for offset, name, status, inode in (
            (0, b'//x\0', 0, 1), (4092, b'//x\0', 0, 1),
            (4093, b'//x\0', -14, None),
            (4032, b'/' * 62 + b'x\0', 0, 1),
            (4033, b'/' * 62 + b'x\0', -14, None),
            (256, b'/' * 63 + b'x\0', -36, None),
            (4032, b'/' * 64, -36, None),
            (4033, b'/' * 63, -14, None),
            (4032, b'/' * 63 + b'\0', 0, 3),
            (4094, b'/\0', 0, 3), (4095, b'/', -14, None)):
        yield fixture('leading-slash-capture-boundaries', f'{offset}-{name.hex()}',
            offset=offset, name=name, namespace=short_namespace, state=normal,
            known_status=status, known_inode=inode)

    for offset, output in ((0, 0), (17, 17), (100, 99), (100, 103), (4087, 3952)):
        yield fixture('leading-slash-output-overlap', f'{offset}-{output}',
            name=b'///alpha\0', offset=offset, output=BASE + output, state=normal,
            dirfd=-1, known_status=0, known_inode=1)

    for index, (rows, name, inode) in enumerate((
            (((2, b'alpha'), (1, b'beta')), b'////alpha\0', 2),
            (((1, b'alpha'), (1, b'beta')), b'///beta\0', 1),
            (((1, b'\x80\xfe'), (2, b'omega')), b'//\x80\xfe\0', 1),
            (((2, b'...'), (1, b'omega')), b'///...\0', 2))):
        yield fixture('leading-slash-dynamic-namespace', str(index), namespace=catalog(rows),
            name=name, state=normal, known_status=0, known_inode=inode)


def resident_cwd_cases():
    normal, live = state_of(Model()), state_of(layout())
    fds = (-100, 0xffffff9c, HIGH | 0xffffff9c, 0x80000000ffffff9c)
    forms = ((0, 256), (BASE, 0), (BASE + 256, 256), (BASE + 4095, 4095))
    for flags, fd, (pointer, offset) in itertools.product(
            (value for value in accepted_flags() if value & EMPTY), fds, forms):
        yield fixture('cwd-flag-forms', f'{flags}-{fd}-{pointer}', name=b'\0',
            pointer=pointer, offset=offset, dirfd=fd, flags=HIGH | flags, nr=HIGH | 262,
            state=normal, known_status=0, known_inode=3)

    for flags in (value for value in accepted_flags() if not value & EMPTY):
        for pointer in (0, BASE + 256):
            yield fixture('cwd-needs-empty-flag', f'{flags}-{pointer}', name=b'\0',
                pointer=pointer, flags=HIGH | flags, known_status=-14 if pointer == 0 else -2)
    for bit in range(32):
        if not ALLOWED & (1 << bit):
            for pointer in (0, BASE + 256):
                yield fixture('cwd-rejects-unknown-flags', f'{bit}-{pointer}', name=b'\0',
                    pointer=pointer, flags=EMPTY | (1 << bit), known_status=-22)

    sizes = ((0, 0), (1, 4096), (511, 512), (513, 4095), (4096, 0))
    epochs = (1, 2, 96, 1 << 63, MASK)
    for mask, shared, sizes_pair, epoch in itertools.product(
            (0, 1, 0x80, 0x55, 0xaa, 255), (False, True), sizes, epochs):
        model = occupied(mask, shared)
        for inode, size in zip(model.inodes, sizes_pair):
            inode[1] = size
        state = state_of(model, epoch=epoch)
        for pointer in (0, BASE + 256):
            yield fixture('cwd-independent-file-state', f'{mask}-{shared}-{sizes_pair}-{epoch}-{pointer}',
                name=b'\0', pointer=pointer, flags=EMPTY, state=state,
                known_status=0, known_inode=3)

    for index, rows in enumerate((
            ((2, b'alpha'), (1, b'beta')), ((1, b'alpha'), (1, b'beta')),
            ((2, b'alpha'), (2, b'beta')), ((1, b'x'), (2, b'y' * 31)),
            ((1, b'.'), (2, b'..')), ((1, b'\x80\xfe'), (2, b'\x01\xff')))):
        for pointer in (0, BASE + 256):
            yield fixture('cwd-namespace-snapshot', f'{index}-{pointer}', name=b'\0',
                pointer=pointer, namespace=catalog(rows), flags=EMPTY, known_status=0, known_inode=3)

    for output in (0, BASE - 1, BASE, BASE + 1, BASE + 17, BASE + 3951, BASE + 3952,
                   BASE + 3953, BASE + 4095, BASE + PAGE, HIGH | BASE, 1 << 47, 1 << 63, MASK - 143, MASK):
        status = 0 if BASE <= output <= BASE + PAGE - STAT else -14
        for pointer in (0, BASE + 256):
            yield fixture('cwd-complete-output-interval', f'{output}-{pointer}', name=b'\0',
                pointer=pointer, output=output, flags=EMPTY, state=normal, known_status=status,
                known_inode=3 if status == 0 else None)
    for offset, output in ((0, 0), (17, 17), (17, 18), (100, 0), (100, 99),
                           (100, 105), (100, 106), (144, 0), (143, 0),
                           (3952, 3952), (4090, 3952), (4095, 3952)):
        yield fixture('cwd-path-output-overlap', f'{offset}-{output}', name=b'\0',
            offset=offset, output=BASE + output, flags=EMPTY, known_status=0, known_inode=3)
    for pointer in (BASE - 1, BASE + PAGE, HIGH | BASE, 1 << 47, 1 << 63, MASK):
        yield fixture('cwd-full-width-path', str(pointer), pointer=pointer, flags=EMPTY,
            known_status=-14)

    for offset, value in ((0, 99), (8, 9), (16, 0), (24, 1), (256, 99), (264, 2),
                          (384, 0), (392, 3), (400, 1 << 63), (408, 0), (408, 4),
                          (416, 1), (424, 0), (424, 3), (776, 4097), (4888, 4097)):
        yield fixture('cwd-canonical-graph', f'{offset}-{value}', name=b'\0', pointer=0,
            state=with_word(live, offset, value), flags=EMPTY, known_status=-5)
    for offset, value in ((8992, 0), (9000, 0), (9008, 3), (9016, 1)):
        yield fixture('cwd-execution-pin', f'{offset}-{value}', name=b'\0', pointer=0,
            state=with_word(live, offset, value), flags=EMPTY, known_status=-5)
    for active, mode, inode in itertools.product((0, 1, 2), (1, 2, 3), (0, 1)):
        status = -5 if active == inode + 1 and mode & 2 else 0
        yield fixture('cwd-active-writer', f'{active}-{mode}-{inode}', name=b'\0', pointer=0,
            state=state_of(layout(mode=mode, inode=inode), active=active), flags=EMPTY,
            known_status=status, known_inode=3 if status == 0 else None)

    bad_graph = with_word(live, 424, 0)
    bad_namespace = with_word(catalog(), 0, 3)
    bad_pin = with_word(live, 9000, 0)
    writer = state_of(layout(), active=1)
    orders = (
        dict(label='graph-before-flags-namespace-output', state=bad_graph, flags=MASK,
             namespace=bad_namespace, output=0, known_status=-5),
        dict(label='flags-before-namespace-pin-output', flags=EMPTY | 1, state=bad_pin,
             namespace=bad_namespace, output=0, known_status=-22),
        dict(label='flags-before-capture', flags=EMPTY | 1, pointer=BASE + PAGE,
             namespace=bad_namespace, output=0, known_status=-22),
        dict(label='capture-before-namespace', pointer=BASE + PAGE, namespace=bad_namespace,
             state=bad_pin, output=0, known_status=-14),
        dict(label='namespace-before-pin-output', namespace=bad_namespace, state=bad_pin,
             output=0, known_status=-5),
        dict(label='other-negative-before-pin-output', dirfd=-1, state=bad_pin,
             output=0, known_status=-9),
        dict(label='pin-before-output', state=bad_pin, output=0, known_status=-5),
        dict(label='writer-before-output', state=writer, output=0, known_status=-5),
        dict(label='output-after-selection', state=normal, output=0, known_status=-14),
        dict(label='number-before-graph', nr=4, state=bad_graph, flags=MASK,
             namespace=bad_namespace, output=0, known_status=-38),
    )
    for row in orders:
        options = dict(name=b'\0', pointer=0, flags=EMPTY)
        options.update(row)
        yield fixture('cwd-error-precedence', **options)
    base = fixture('cwd-shape', 'base', name=b'\0', pointer=0, flags=EMPTY,
                   known_status=0, known_inode=3)
    for root, lengths in ((0, (223, 225)), (1, (4095, 4097)), (2, (9023, 9025))):
        for length in lengths:
            roots = list(base.before)
            roots[root] = roots[root][:length].ljust(length, b'Q')
            yield Case('cwd-exact-root-shapes', f'{root}-{length}', tuple(roots), -22)


def root_path_cases():
    normal, live = state_of(Model()), state_of(layout())
    for slash_count, dirfd, flags in itertools.product(range(1, 64), ROOT_PATH_DIRFDS, (0, EMPTY)):
        yield fixture('root-length-dirfd', f'{slash_count}-{dirfd}-{flags}',
            name=b'/' * slash_count + b'\0', dirfd=dirfd, flags=flags, state=live,
            known_status=0, known_inode=3)
    for flags, slash_count, dirfd in itertools.product(accepted_flags(), (1, 2, 63), (-100, -1, 0, 8)):
        yield fixture('root-all-flags', f'{flags}-{slash_count}-{dirfd}',
            name=b'/' * slash_count + b'\0', dirfd=HIGH | (dirfd & 0xffffffff),
            flags=HIGH | flags, nr=HIGH | 262, state=normal, known_status=0, known_inode=3)
    for bit in range(32):
        if not ALLOWED & (1 << bit):
            for slash_count, flags in itertools.product((1, 63), (0, EMPTY)):
                yield fixture('root-unknown-flags', f'{bit}-{slash_count}-{flags}',
                    name=b'/' * slash_count + b'\0', dirfd=0, state=live,
                    flags=HIGH | flags | (1 << bit), known_status=-22)

    sizes = ((0, 0), (1, 4096), (511, 512), (513, 4095), (4096, 0))
    for mask, shared, size_pair, epoch in itertools.product(
            (0, 1, 0x80, 0x55, 0xaa, 255), (False, True), sizes, (1, 2, 96, 1 << 63, MASK)):
        model = occupied(mask, shared)
        for inode, size in zip(model.inodes, size_pair):
            inode[1] = size
        yield fixture('root-independent-file-state', f'{mask}-{shared}-{size_pair}-{epoch}',
            name=b'/' * 63 + b'\0', dirfd=MASK, state=state_of(model, epoch=epoch),
            known_status=0, known_inode=3)

    for index, rows in enumerate((
            ((2, b'alpha'), (1, b'beta')), ((1, b'alpha'), (1, b'beta')),
            ((2, b'alpha'), (2, b'beta')), ((1, b'x'), (2, b'y' * 31)),
            ((1, b'.'), (2, b'..')), ((1, b'\x80\xfe'), (2, b'\x01\xff')))):
        for slash_count in (1, 63):
            yield fixture('root-namespace-snapshot', f'{index}-{slash_count}',
                name=b'/' * slash_count + b'\0', namespace=catalog(rows),
                dirfd=8, known_status=0, known_inode=3)
    invalid_namespaces = []
    for row_offset in (0, 48):
        for field, value in ((0, 0), (0, 3), (0, MASK), (8, 0), (8, 32), (8, MASK)):
            invalid_namespaces.append((f'{row_offset}-{field}-{value}',
                                       with_word(catalog(), row_offset + field, value)))
        for byte_offset, value in ((16, 0), (16, 47), (47, 1)):
            namespace = bytearray(catalog())
            namespace[row_offset + byte_offset] = value
            invalid_namespaces.append((f'{row_offset}-byte-{byte_offset}-{value}', bytes(namespace)))
    invalid_namespaces.append(('duplicate', catalog(((1, b'alpha'), (2, b'alpha')))))
    for label, namespace in invalid_namespaces:
        yield fixture('root-namespace-refusal', label, name=b'///\0', dirfd=0,
            state=live, flags=EMPTY, namespace=namespace, known_status=-5)

    for slash_count, output in itertools.product((1, 63),
            (0, BASE - 1, BASE, BASE + 1, BASE + 17, BASE + 144, BASE + 3951,
             BASE + 3952, BASE + 3953, BASE + 4095, BASE + PAGE, HIGH | BASE,
             1 << 47, 1 << 63, MASK - 143, MASK)):
        status = 0 if BASE <= output <= BASE + PAGE - STAT else -14
        yield fixture('root-output-interval', f'{slash_count}-{output}',
            name=b'/' * slash_count + b'\0', dirfd=-1, output=output,
            known_status=status, known_inode=3 if status == 0 else None)
    for slash_count in (1, 2, 3, 32, 63):
        overlaps = ((0, 0), (17, 17), (17, 18), (100, 0), (100, 99), (100, 105),
                    (100, 106), (144, 0), (143, 0), (3952, 3952), (4032, 3952),
                    (PAGE - slash_count - 1, 3952))
        for index, (offset, output) in enumerate(overlaps):
            yield fixture('root-output-overlap', f'{slash_count}-{index}-{offset}-{output}',
                name=b'/' * slash_count + b'\0', offset=offset, output=BASE + output,
                dirfd=8, known_status=0, known_inode=3)

    boundaries = []
    for slash_count in (1, 2, 3, 32, 63):
        boundaries.append((PAGE - slash_count - 1, b'/' * slash_count + b'\0', 0))
        boundaries.append((PAGE - slash_count, b'/' * slash_count, -14))
    boundaries.extend(((256, b'/' * 64 + b'\0', -36), (4032, b'/' * 64, -36),
                       (4033, b'/' * 64 + b'\0', -14), (256, b'/' * 65 + b'\0', -36),
                       (256, b'/\0ignored', 0)))
    for index, (offset, name, status) in enumerate(boundaries):
        yield fixture('root-capture-boundaries', f'{index}-{offset}-{name.hex()}',
            name=name, offset=offset, flags=EMPTY, dirfd=0, state=live,
            known_status=status, known_inode=3 if status == 0 else None)
    for pointer in (0, BASE - 1, BASE + PAGE, HIGH | BASE, 1 << 47, 1 << 63, MASK):
        yield fixture('root-full-width-path', str(pointer), name=b'/\0', pointer=pointer,
            dirfd=8, known_status=-14)

    for offset, value in ((0, 99), (8, 9), (16, 0), (24, 1), (256, 99), (264, 2),
                          (384, 0), (392, 3), (400, 1 << 63), (408, 0), (408, 4),
                          (416, 1), (424, 0), (424, 3), (776, 4097), (4888, 4097)):
        yield fixture('root-canonical-graph', f'{offset}-{value}', name=b'/\0',
            dirfd=-1, state=with_word(live, offset, value), known_status=-5)
    for offset, value in ((8992, 0), (9000, 0), (9008, 3), (9016, 1)):
        yield fixture('root-execution-pin', f'{offset}-{value}', name=b'//\0',
            dirfd=8, state=with_word(live, offset, value), known_status=-5)
    for active, mode, inode in itertools.product((0, 1, 2), (1, 2, 3), (0, 1)):
        status = -5 if active == inode + 1 and mode & 2 else 0
        yield fixture('root-active-writer', f'{active}-{mode}-{inode}', name=b'///\0',
            dirfd=8, state=state_of(layout(mode=mode, inode=inode), active=active),
            known_status=status, known_inode=3 if status == 0 else None)

    bad_graph = with_word(live, 424, 0)
    bad_namespace = with_word(catalog(), 0, 3)
    bad_pin = with_word(live, 9000, 0)
    writer = state_of(layout(), active=1)
    orders = (
        dict(label='number-before-graph', nr=4, state=bad_graph, flags=MASK,
             namespace=bad_namespace, output=0, known_status=-38),
        dict(label='graph-before-flags-and-capture', pointer=BASE + PAGE, state=bad_graph,
             flags=1, namespace=bad_namespace, output=0, known_status=-5),
        dict(label='flags-before-capture-limit', name=b'/' * 64, flags=1,
             namespace=bad_namespace, state=bad_pin, output=0, known_status=-22),
        dict(label='flags-before-capture-fault', pointer=BASE + PAGE, flags=1,
             namespace=bad_namespace, state=bad_pin, output=0, known_status=-22),
        dict(label='capture-limit-before-namespace', name=b'/' * 64,
             namespace=bad_namespace, state=bad_pin, output=0, known_status=-36),
        dict(label='capture-fault-before-namespace', pointer=BASE + PAGE,
             namespace=bad_namespace, state=bad_pin, output=0, known_status=-14),
        dict(label='namespace-before-pin', namespace=bad_namespace, state=bad_pin,
             output=0, known_status=-5),
        dict(label='pin-before-output', state=bad_pin, output=0, known_status=-5),
        dict(label='writer-before-output', state=writer, output=0, known_status=-5),
        dict(label='output-after-root', state=normal, output=0, known_status=-14),
        dict(label='ignored-closed-fd-before-pin', dirfd=-1, state=bad_pin,
             output=0, known_status=-5),
        dict(label='ignored-regular-fd-before-output', dirfd=0, state=live,
             output=0, known_status=-14),
        dict(label='root-no-empty-bypass-flags', dirfd=0, flags=MASK, state=bad_pin,
             namespace=bad_namespace, output=0, known_status=-22),
        dict(label='root-no-empty-bypass-namespace', dirfd=0, flags=EMPTY,
             state=bad_pin, namespace=bad_namespace, output=0, known_status=-5),
    )
    for row in orders:
        options = dict(name=b'///\0', dirfd=8)
        options.update(row)
        yield fixture('root-error-precedence', **options)

    for name in (b'.', b'..', b'/.', b'/..', b'//.', b'///..', b'alpha/',
                 b'/alpha/', b'//alpha/', b'alpha/beta', b'/alpha/beta', b'//alpha//beta'):
        for dirfd in (-100, -1, 0):
            status = -95 if name.startswith(b'/') or dirfd == -100 else -9 if dirfd == -1 else -20
            yield fixture('root-other-syntax-refusal', f'{dirfd}-{name.hex()}',
                name=name + b'\0', dirfd=dirfd, state=live, known_status=status)
    base = fixture('root-shape', 'base', name=b'/\0', known_status=0, known_inode=3)
    for root_index, lengths in ((0, (223, 225)), (1, (4095, 4097)), (2, (9023, 9025))):
        for length in lengths:
            roots = list(base.before)
            roots[root_index] = roots[root_index][:length].ljust(length, b'Q')
            yield Case('root-exact-shapes', f'{root_index}-{length}', tuple(roots), -22)


def cases(*, include_root_path_cases=True):
    normal, live = state_of(Model()), state_of(layout())
    yield from resident_cwd_cases()
    yield from leading_slash_cases(normal, live)
    for flags in accepted_flags():
        for name, fd, inode in ((b'alpha\0', -100, 1), (b'/beta\0', 0xffffffff, 2)):
            yield fixture('all-allowed-flag-combinations', f'{flags}-{fd}', name=name,
                dirfd=HIGH | (fd & 0xffffffff), flags=HIGH | flags, nr=HIGH | 262,
                known_status=0, known_inode=inode, seed=flags)
        for pointer in (0, BASE + 256):
            status = 0 if flags & EMPTY else (-14 if pointer == 0 else -2)
            yield fixture('empty-flag-combinations', f'{flags}-{pointer}', name=b'\0',
                pointer=pointer, dirfd=HIGH, flags=HIGH | flags, state=live,
                known_status=status, known_inode=1 if status == 0 else None)

    for bit in range(32):
        if ALLOWED & (1 << bit):
            continue
        unknown = 1 << bit
        for name in (b'alpha\0', b'/alpha\0'):
            yield fixture('unknown-normal-flags', f'{bit}-{name.hex()}', name=name,
                flags=unknown, pointer=BASE + 256, known_status=-22)
        yield fixture('unknown-normal-flags', f'{bit}-capture-error', pointer=0,
                      flags=unknown, known_status=-22)
        for pointer in (0, BASE + 256):
            yield fixture('fast-fd-flag-bypass', f'{bit}-{pointer}', name=b'\0', pointer=pointer,
                dirfd=HIGH | 7, state=live, flags=EMPTY | unknown, namespace=bytes(96),
                known_status=0, known_inode=1)
        yield fixture('fast-fd-flag-bypass', f'{bit}-missing', name=b'\0', dirfd=1,
            state=live, flags=EMPTY | unknown, namespace=bytes(96), known_status=-9)
        yield fixture('negative-fd-flags-first', str(bit), name=b'\0', dirfd=-1,
            flags=EMPTY | unknown, known_status=-22)
    for flags in (0xffffffff, MASK, HIGH | EMPTY, HIGH | ALLOWED):
        for pointer in (0, BASE + 256, BASE + 4095):
            yield fixture('fast-fd-all-flags', f'{flags}-{pointer}', name=b'\0',
                offset=4095 if pointer == BASE + 4095 else 256, pointer=pointer,
                dirfd=HIGH, state=live, flags=flags, namespace=bytes(96),
                known_status=0, known_inode=1)

    for mask in range(256):
        for shared in (False, True):
            model = occupied(mask, shared)
            state = state_of(model)
            for fd in range(8):
                present = bool(mask & (1 << fd))
                inode = 1 if shared else fd % 2 + 1
                for pointer in (0, BASE + 256):
                    yield fixture('every-fd-occupancy-and-slot', f'{mask}-{shared}-{fd}-{pointer}',
                        name=b'\0', pointer=pointer, dirfd=HIGH | fd, state=state,
                        flags=0xffffffff, namespace=bytes(96), seed=fd,
                        known_status=0 if present else -9, known_inode=inode if present else None)
            yield fixture('pathname-independent-of-fd-capacity', f'{mask}-{shared}',
                state=state, known_status=0, known_inode=1, seed=mask)

    fds = (-100, -101, -1, -2147483648, 0, 1, 7, 8, 2147483647, 0x100000000,
           HIGH, HIGH | 7, HIGH | 0xffffff9c, HIGH | 0xffffffff)
    names = (b'alpha\0', b'/alpha\0', b'missing\0', b'/missing\0', b'.\0', b'..\0',
             b'alpha/\0', b'alpha/beta\0', b'/\0', b'//alpha\0', b'/.\0', b'/..\0')
    for fd, name in itertools.product(fds, names):
        narrowed = signed32(fd)
        root_path = name == b'/\0'
        if not name.startswith(b'/') and narrowed != -100:
            status = -20 if narrowed in (0, 7) else -9
        elif name.rstrip(b'\0') in (b'alpha', b'/alpha', b'//alpha'):
            status = 0
        elif root_path:
            status = 0
        elif name.rstrip(b'\0') in (b'missing', b'/missing'):
            status = -2
        else:
            status = -95
        yield fixture('dirfd-path-form-order', f'{fd}-{name.hex()}', dirfd=fd, name=name,
            state=live, flags=ALLOWED, known_status=status,
            known_inode=(3 if root_path else 1) if status == 0 else None)
    for fd, pointer in itertools.product(fds, (0, BASE + 256)):
        narrowed = signed32(fd)
        status = 0 if narrowed in (0, 7, -100) else -9
        inode = 3 if narrowed == -100 else 1
        yield fixture('empty-signed-dirfd', f'{fd}-{pointer}', name=b'\0', pointer=pointer,
            dirfd=fd, flags=EMPTY, state=live, known_status=status,
            known_inode=inode if status == 0 else None)
    for fd in (-100, -1, 0, 1, 7, 8):
        yield fixture('empty-needs-flag', str(fd), name=b'\0', dirfd=fd,
                      state=live, flags=0, known_status=-2)

    for size, inode, mode in itertools.product((0, 1, 7, 511, 512, 513, 4095, 4096), (0, 1), (1, 2, 3)):
        model = layout(inode=inode, size=size, mode=mode, cursor=(1 << 63) - 1)
        state = state_of(model)
        for empty in (False, True):
            yield fixture('size-mode-cursor-boundaries', f'{size}-{inode}-{mode}-{empty}',
                name=b'\0' if empty else (b'alpha\0' if inode == 0 else b'beta\0'),
                dirfd=HIGH if empty else -100, flags=EMPTY if empty else ALLOWED,
                state=state, output=BASE + size % 3953, known_status=0, known_inode=inode + 1)
    for generation in (MASK - 1, MASK):
        for shared in (False, True):
            model = occupied(255, shared)
            for row in model.fds:
                row[0] = generation
            for row in model.ofds:
                row[0] = generation
                if row[1] is not None:
                    row[2] = (1 << 63) - 1
            for row in model.inodes:
                row[0] = generation
            state = state_of(model, epoch=MASK)
            for fd in range(8):
                yield fixture('observation-does-not-reserve-generation', f'{generation}-{shared}-{fd}',
                    name=b'\0', dirfd=fd, flags=EMPTY, state=state, known_status=0,
                    known_inode=1 if shared else fd % 2 + 1)

    namespaces = (
        (((2, b'alpha'), (1, b'beta')), b'alpha\0', 2),
        (((1, b'alpha'), (1, b'beta')), b'/beta\0', 1),
        (((2, b'alpha'), (2, b'beta')), b'beta\0', 2),
        (((1, b'x'), (2, b'y' * 31)), b'y' * 31 + b'\0', 2),
        (((1, b'...'), (2, b'omega')), b'...\0', 1),
        (((1, b'alpha'), (2, b'alphab')), b'alphab\0', 2),
        (((1, b'\x80\xfe'), (2, b'\x01\xff')), b'/\x80\xfe\0', 1))
    for index, (rows, name, inode) in enumerate(namespaces):
        yield fixture('dynamic-namespace', str(index), namespace=catalog(rows), name=name,
                      flags=ALLOWED, known_status=0, known_inode=inode)
    bad_namespaces = []
    for row in (0, 48):
        for field, values in ((0, (0, 3, MASK)), (8, (0, 32, MASK))):
            for value in values:
                bad_namespaces.append((f'{row}-{field}-{value}', with_word(catalog(), row + field, value)))
        for byte, value in ((16, 0), (16, 47), (47, 1)):
            data = bytearray(catalog()); data[row + byte] = value
            bad_namespaces.append((f'{row}-byte{byte}-{value}', bytes(data)))
    bad_namespaces.append(('duplicate', catalog(((1, b'alpha'), (2, b'alpha')))))
    for label, namespace in bad_namespaces:
        yield fixture('namespace-admission', label, namespace=namespace, known_status=-5)
        yield fixture('empty-fd-skips-namespace', label, namespace=namespace, name=b'\0',
                      state=live, dirfd=0, flags=EMPTY, known_status=0, known_inode=1)
        yield fixture('negative-empty-validates-namespace', label, namespace=namespace, name=b'\0',
                      state=live, dirfd=-100, flags=EMPTY, known_status=-5)

    for pointer in (0, BASE - 1, BASE + PAGE, HIGH | BASE, 1 << 47, 1 << 63, MASK):
        yield fixture('full-width-path-interval', str(pointer), pointer=pointer, known_status=-14)
        if pointer:
            yield fixture('empty-flag-does-not-erase-bad-pointer', str(pointer), pointer=pointer,
                          dirfd=0, flags=EMPTY, state=live, known_status=-14)
    for offset, name, status, inode in (
            (0, b'alpha\0', 0, 1), (4090, b'alpha\0', 0, 1),
            (4091, b'beta\0', 0, 2), (4092, b'beta\0', -14, None),
            (4095, b'\0', -2, None), (4095, b'x', -14, None),
            (4032, b'x' * 64, -36, None), (4033, b'x' * 63, -14, None),
            (4032, b'x' * 63 + b'\0', -2, None),
            (256, b'x' * 64 + b'\0', -36, None),
            (256, b'x' * 63 + b'\0', -2, None)):
        yield fixture('bounded-capture', f'{offset}-{name.hex()}', offset=offset, name=name,
                      known_status=status, known_inode=inode)
    for offset in (0, 1, 17, 4032, 4095):
        yield fixture('first-nul-empty-path', str(offset), offset=offset, name=b'\0',
                      dirfd=7, flags=MASK, state=live, known_status=0, known_inode=1)
    for output in (0, BASE - 1, BASE, BASE + 1, BASE + 17, BASE + 144,
                   BASE + 3951, BASE + 3952, BASE + 3953, BASE + 4095,
                   BASE + PAGE, HIGH | BASE, 1 << 47, 1 << 63, MASK - 143, MASK):
        status = 0 if BASE <= output <= BASE + 3952 else -14
        for empty in (False, True):
            yield fixture('complete-output-interval', f'{output}-{empty}', output=output,
                name=b'\0' if empty else b'alpha\0', flags=EMPTY if empty else 0,
                dirfd=0 if empty else -100, state=live, known_status=status,
                known_inode=1 if status == 0 else None)
    for offset, output in ((0, 0), (17, 17), (17, 18), (100, 0), (100, 99),
                           (100, 105), (100, 106), (144, 0), (143, 0),
                           (3952, 3952), (4090, 3952), (4095, 3952)):
        for empty in (False, True):
            if offset == 4095 and not empty:
                continue
            yield fixture('overlapping-path-output', f'{offset}-{output}-{empty}',
                offset=offset, output=BASE + output, name=b'\0' if empty else b'alpha\0',
                dirfd=0 if empty else -100, flags=EMPTY if empty else 0,
                state=live, known_status=0, known_inode=1)
    for nr in (0, 4, 5, 6, 261, 263, 332, HIGH | 4, (1 << 30) | 262, MASK):
        yield fixture('unsupported-low-number', str(nr), nr=nr, pointer=0, output=0,
                      flags=MASK, state=with_word(live, 424, 0), known_status=-38)

    graph_errors = ((0, 99), (8, 9), (16, 0), (24, 1), (256, 99), (264, 2),
                    (384, 0), (392, 3), (400, 1 << 63), (408, 0), (408, 4),
                    (416, 1), (424, 0), (424, 3), (776, 4097), (4888, 4097))
    for offset, value in graph_errors:
        for empty in (False, True):
            yield fixture('complete-canonical-graph', f'{offset}-{value}-{empty}',
                state=with_word(live, offset, value), name=b'\0' if empty else b'alpha\0',
                dirfd=0 if empty else -100, flags=EMPTY if empty else 0, known_status=-5)
    for offset, value in ((8992, 0), (9000, 0), (9008, 3), (9016, 1)):
        for empty in (False, True):
            yield fixture('execution-pin', f'{offset}-{value}-{empty}',
                state=with_word(live, offset, value), name=b'\0' if empty else b'alpha\0',
                dirfd=0 if empty else -100, flags=EMPTY if empty else 0, known_status=-5)
    for active, mode, empty in itertools.product((0, 1, 2), (1, 2, 3), (False, True)):
        state = state_of(layout(mode=mode), active=active)
        yield fixture('active-writer', f'{active}-{mode}-{empty}', state=state,
            name=b'\0' if empty else b'beta\0', dirfd=0 if empty else -100,
            flags=EMPTY if empty else 0, known_status=-5 if active == 1 and mode & 2 else 0,
            known_inode=None if active == 1 and mode & 2 else (1 if empty else 2))

    bad_graph, bad_namespace = with_word(live, 424, 0), with_word(catalog(), 0, 3)
    bad_pin, writer = with_word(live, 9000, 0), state_of(layout(), active=1)
    orders = [
        dict(label='graph-before-fast-invalid-fd', name=b'\0', pointer=0, dirfd=8,
             flags=MASK, state=bad_graph, known_status=-5),
        dict(label='graph-before-flag-and-capture', pointer=0, flags=1, state=bad_graph, known_status=-5),
        dict(label='graph-before-failed-capture', pointer=0, state=bad_graph, known_status=-5),
        dict(label='fast-badfd-before-flags-namespace-pin-output', name=b'\0', dirfd=1,
             flags=MASK, state=bad_pin, namespace=bad_namespace, output=0, known_status=-9),
        dict(label='fast-badfd-before-writer', name=b'\0', dirfd=1,
             flags=EMPTY, state=writer, output=0, known_status=-9),
        dict(label='fast-pin-before-output', name=b'\0', dirfd=0,
             flags=MASK, state=bad_pin, namespace=bad_namespace, output=0, known_status=-5),
        dict(label='fast-writer-before-output', name=b'\0', dirfd=0,
             flags=MASK, state=writer, namespace=bad_namespace, output=0, known_status=-5),
        dict(label='normal-flags-before-capture', pointer=0, flags=1, known_status=-22),
        dict(label='negative-empty-flags-before-namespace', name=b'\0', dirfd=-1,
             flags=MASK, namespace=bad_namespace, known_status=-22),
        dict(label='capture-before-namespace', pointer=0, namespace=bad_namespace, known_status=-14),
        dict(label='long-before-namespace', name=b'x' * 64, namespace=bad_namespace, known_status=-36),
        dict(label='empty-no-flag-before-namespace', name=b'\0', namespace=bad_namespace, known_status=-2),
        dict(label='namespace-before-bad-dirfd', dirfd=8, namespace=bad_namespace, known_status=-5),
        dict(label='namespace-before-live-dirfd-form', dirfd=0, name=b'..\0', state=live,
             namespace=bad_namespace, known_status=-5),
        dict(label='negative-empty-namespace-before-dirfd', name=b'\0', dirfd=-1,
             flags=EMPTY, namespace=bad_namespace, known_status=-5),
        dict(label='bad-dirfd-before-form', dirfd=8, name=b'..\0', state=bad_pin,
             output=0, known_status=-9),
        dict(label='live-dirfd-before-form', dirfd=0, name=b'..\0', state=bad_pin,
             output=0, known_status=-20),
        dict(label='live-dirfd-before-missing', dirfd=0, name=b'missing\0', state=bad_pin,
             output=0, known_status=-20),
        dict(label='absolute-form-before-pin', dirfd=8, name=b'/..\0', state=bad_pin,
             output=0, known_status=-95),
        dict(label='absolute-lookup-before-pin', dirfd=8, name=b'/missing\0', state=bad_pin,
             output=0, known_status=-2),
        dict(label='normal-pin-before-output', state=bad_pin, output=0, known_status=-5),
        dict(label='normal-writer-before-output', state=writer, output=0, known_status=-5),
        dict(label='graph-before-leading-slashes-and-flags', name=b'//alpha\0',
             state=bad_graph, flags=1, known_status=-5),
        dict(label='flags-before-leading-slash-capture-limit', name=b'/' * 64,
             flags=1, known_status=-22),
        dict(label='leading-slash-capture-limit-before-namespace', name=b'/' * 64,
             namespace=bad_namespace, known_status=-36),
        dict(label='leading-slash-page-end-before-namespace', name=b'//alpha\0', offset=4093,
             namespace=bad_namespace, known_status=-14),
        dict(label='namespace-before-leading-slash-lookup', name=b'//alpha\0',
             namespace=bad_namespace, output=0, known_status=-5),
        dict(label='leading-slash-root-before-pin', name=b'///\0', dirfd=0,
             flags=EMPTY, state=bad_pin, output=0, known_status=-5),
        dict(label='leading-slash-internal-separator-before-pin', name=b'//alpha/beta\0',
             state=bad_pin, output=0, known_status=-95),
        dict(label='leading-slash-lookup-before-pin', name=b'//missing\0', dirfd=8,
             state=bad_pin, output=0, known_status=-2),
        dict(label='leading-slash-pin-before-output', name=b'//alpha\0',
             state=bad_pin, output=0, known_status=-5),
        dict(label='leading-slash-writer-before-output', name=b'//alpha\0',
             state=writer, output=0, known_status=-5),
        dict(label='leading-slash-complete-output-interval', name=b'//alpha\0',
             output=BASE + PAGE - STAT + 1, known_status=-14),
    ]
    for options in orders:
        yield fixture('error-precedence', **options)
    base = fixture('shape', 'base', nr=4, pointer=0, state=bad_graph, flags=MASK)
    for root, lengths in ((0, (0, 1, 127, 128, 223, 225)),
                          (1, (0, 1, 4095, 4097)), (2, (0, 1, 8992, 9023, 9025))):
        for length in lengths:
            roots = list(base.before)
            roots[root] = roots[root][:length].ljust(length, b'Q')
            yield Case('exact-root-shapes', f'{root}-{length}', tuple(roots), -22)

    rng = random.Random(0x4e45574653544154)
    for lifetime in range(8):
        model = Model()
        for step in range(32):
            op = rng.choice((0, 0, 1, 2, 3, 4, 7, 8))
            if op == 0:
                model.operate(op, rng.choice((1, 2)), rng.choice((1, 2, 3)),
                              rng.choice((0, 1024)), rng.randrange(2))
            elif op in (1, 2):
                model.operate(op, rng.randrange(8))
            elif op == 7:
                model.operate(op, rng.randrange(8), rng.choice((0, 1, 17, 4095)), rng.randrange(3))
            elif op == 8:
                model.operate(op, rng.randrange(8), rng.choice((0, 1, 31, 513, 4095, 4096)))
            else:
                count = rng.choice((0, 1, 5, 17))
                model.operate(op, rng.randrange(8), count, user=bytes([step + 1]) * count)
            state = state_of(model)
            assert graph_valid(state) and pin_valid(state) and not active_writer(state)
            for inode, name in ((1, b'alpha\0'), (2, b'/beta\0')):
                yield fixture('pure-file-histories', f'{lifetime}-{step}-{op}-path{inode}',
                    state=state, name=name, flags=ALLOWED, known_status=0, known_inode=inode)
            for fd in (step % 8, (step + 3) % 8):
                obj = model.fds[fd][1]
                inode = model.ofds[obj][1] + 1 if obj is not None else None
                yield fixture('pure-file-histories', f'{lifetime}-{step}-{op}-fd{fd}',
                    state=state, name=b'\0', dirfd=HIGH | fd, flags=MASK,
                    known_status=0 if obj is not None else -9, known_inode=inode)
    if include_root_path_cases:
        yield from root_path_cases()


def add_fixture_identity(digest, case, status):
    digest.update((case.group + '\0' + case.label + '\0').encode())
    for value in case.before:
        digest.update(struct.pack('<Q', len(value)))
        digest.update(value)
    digest.update(struct.pack('<Q', status))


def pure_preflight():
    groups, statuses, phases = Counter(), Counter(), Counter()
    historical_statuses, updated_existing_statuses, transitions = Counter(), Counter(), Counter()
    added_statuses, added_groups = Counter(), Counter()
    known = 0
    digest = hashlib.sha256()
    historical_digest = hashlib.sha256()
    flag_values = set()
    for case in cases():
        wanted = expected(*case.before)
        assert case.known_status is not None
        assert wanted['signed_status'] == case.known_status, (case.group, case.label, wanted)
        known += 1
        if case.known_inode is not None:
            assert wanted.get('inode') == case.known_inode, (case.group, case.label, wanted)
        q, user, state = case.before
        aq, au, ast = wanted['after']
        assert aq == q and ast == state
        if wanted['status']:
            assert au == user and not wanted['publication']
        else:
            offset = wanted['output_offset']
            output = au[offset:offset + STAT]
            assert len(au) == len(user)
            assert au[:offset] == user[:offset] and au[offset + STAT:] == user[offset + STAT:]
            if wanted['phase'] in ('publish-cwd', 'publish-root-path'):
                assert output == cwd_stat_bytes() and (wanted['inode'], wanted['size']) == (3, 96)
                assert struct.unpack_from('<QQQIIIIQqqq', output) == (
                    1, 3, 2, 0o040755, 0, 0, 0, 0, 96, PAGE, 0)
            else:
                assert struct.unpack_from('<QQQIIIIQqqq', output) == (
                    1, wanted['inode'], 1, 0o100600, 0, 0, 0, 0, wanted['size'], PAGE, 8)
            assert output[72:] == bytes(72)
        if case.group == 'all-allowed-flag-combinations':
            flag_values.add(word(q, 64) & 0xffffffff)
        groups[case.group] += 1
        statuses[str(wanted['signed_status'])] += 1
        phases[wanted['phase']] += 1
        add_fixture_identity(digest, case, wanted['status'])
        if case.group.startswith('root-'):
            added_groups[case.group] += 1
            added_statuses[str(wanted['signed_status'])] += 1
        else:
            previous = expected(*case.before, allow_root_paths=False)
            historical_statuses[str(previous['signed_status'])] += 1
            updated_existing_statuses[str(wanted['signed_status'])] += 1
            add_fixture_identity(historical_digest, case, previous['status'])
            if previous != wanted:
                assert previous['phase'] == 'component' and previous['signed_status'] == -95
                assert wanted['phase'] in ('publish-root-path', 'execution-pin')
                transitions[f"{previous['signed_status']}->{wanted['signed_status']}"] += 1
    assert groups['every-fd-occupancy-and-slot'] == 256 * 2 * 8 * 2
    assert flag_values == set(accepted_flags()) and len(flag_values) == 32
    assert groups['cwd-flag-forms'] == 16 * 4 * 4
    assert groups['cwd-independent-file-state'] == 6 * 2 * 5 * 5 * 2
    assert groups['cwd-path-output-overlap'] == 12 and phases['publish-cwd'] > 0
    assert sum(historical_statuses.values()) == ROOT_PATH_BASE_CASES
    assert dict(historical_statuses) == ROOT_PATH_BASE_STATUSES
    assert historical_digest.hexdigest() == ROOT_PATH_BASE_FIXTURE_SHA256
    assert dict(transitions) == {'-95->0': 25, '-95->-5': 1}
    assert dict(added_groups) == ROOT_PATH_ADDED_GROUP_COUNTS
    assert dict(added_statuses) == ROOT_PATH_ADDED_STATUSES
    assert set(statuses) == {'0', '-2', '-5', '-9', '-14', '-20', '-22', '-36', '-38', '-95'}
    return dict(status='PASS', model_cases=sum(groups.values()), a_priori_status_assertions=known,
                groups=dict(groups), signed_status_counts=dict(statuses), phases=dict(phases),
                fixture_and_expected_status_sha256=digest.hexdigest(), accepted_flag_combinations=32,
                root_path_increment=dict(base_source_sha256=ROOT_PATH_BASE_SOURCE_SHA256,
                    previous_model_cases=ROOT_PATH_BASE_CASES,
                    previous_signed_status_counts=dict(historical_statuses),
                    historical_fixture_and_expected_status_sha256=historical_digest.hexdigest(),
                    updated_existing_signed_status_counts=dict(updated_existing_statuses),
                    changed_existing_cases=sum(transitions.values()),
                    unchanged_existing_cases=ROOT_PATH_BASE_CASES - sum(transitions.values()),
                    existing_status_transitions=dict(transitions),
                    complete_other_existing_model_results_unchanged=True,
                    added_model_cases=sum(added_groups.values()),
                    added_signed_status_counts=dict(added_statuses)),
                descriptor_occupancy_masks=256, occupancy_models=['shared-ofd', 'independent-ofds'],
                native_calls=0, guest_boots=0, actual_syscalls=0)


def load_library(library, object_path):
    object_data, library_data = Path(object_path).read_bytes(), Path(library).read_bytes()
    original, linked = elf(object_data), elf(library_data)
    native_text = original['sections']['.text']['data']
    section = linked['sections']['.text']
    assert section['data'] == native_text, 'ordinary link changed native text'
    loaded = C.CDLL(str(Path(library).resolve()))
    function = getattr(loaded, EXPORT)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint64
    function.library = loaded
    address = C.cast(function, C.c_void_p).value
    text_address = address - linked['symbols'][EXPORT]['value'] + section['address']
    assert C.string_at(text_address, len(native_text)) == native_text
    function.loaded_text = (text_address, native_text)
    return function, dict(object=identity(object_path), shared_library=identity(library),
                          text_bytes=len(native_text), text_sha256=sha(native_text),
                          object_linked_loaded_text_equal=True)


class Blobs:
    """Store complete observed roots once, addressed by their checked hash."""
    def __init__(self, stream):
        self.stream, self.values = stream, {}

    def put(self, value):
        key = sha(value)
        if key in self.values:
            assert self.values[key] == value
        else:
            self.values[key] = value
            self.stream.write(json.dumps(dict(sha256=key, bytes=len(value), hex=value.hex()),
                                         sort_keys=True, separators=(',', ':')) + '\n')
        return key


def native_campaign(function, trace, blobs):
    groups, statuses, phases = Counter(), Counter(), Counter()
    compared = canary_bytes = publications = refused = 0
    for index, case in enumerate(cases()):
        wanted = expected(*case.before)
        result, after, before_canaries, after_canaries = invoke(function, case.before)
        row = dict(index=index, group=case.group, label=case.label,
            known_signed_status=case.known_status, known_inode=case.known_inode,
            before=[blobs.put(value) for value in case.before], after=[blobs.put(value) for value in after],
            raw_return=result, signed_return=signed(result), expected_raw_return=wanted['status'],
            expected_phase=wanted['phase'], canaries_before=[value.hex() for value in before_canaries],
            canaries_after=[value.hex() for value in after_canaries],
            root_bytes_compared=sum(map(len, case.before)), canary_bytes_compared=192)
        trace.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')
        assert result == wanted['status'], (case.group, case.label, signed(result), wanted['signed_status'])
        assert before_canaries == after_canaries, (case.group, case.label, 'canary changed')
        for root, (actual, predicted) in enumerate(zip(after, wanted['after'])):
            assert actual == predicted, (case.group, case.label, 'root', root,
                next((at for at, (a, b) in enumerate(zip(actual, predicted)) if a != b), None))
        assert after[0] == case.before[0] and after[2] == case.before[2]
        if result:
            assert after == case.before
            refused += 1
        else:
            publications += 1
        compared += sum(map(len, case.before))
        canary_bytes += sum(map(len, before_canaries))
        groups[case.group] += 1
        statuses[str(signed(result))] += 1
        phases[wanted['phase']] += 1
    return dict(status='PASS', native_calls=sum(groups.values()), publications=publications,
                refusals=refused, groups=dict(groups), signed_status_counts=dict(statuses), phases=dict(phases),
                exact_root_bytes_compared=compared, canary_bytes_compared=canary_bytes,
                output_structure_bytes_compared=publications * STAT,
                complete_request_user_state_compared=True, all_canaries_retained=True,
                request_and_complete_state_retained=True, all_refusals_preserve_all_roots=True,
                evidence_root_blobs=len(blobs.values), evidence_uncompressed_root_bytes=sum(map(len, blobs.values.values())))


def replay_trace(trace_path, blob_path):
    """Same-oracle saved-buffer replay; this is not another independent oracle."""
    values = {}
    with gzip.open(blob_path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            value = bytes.fromhex(row['hex'])
            assert sha(value) == row['sha256'] and len(value) == row['bytes']
            assert row['sha256'] not in values
            values[row['sha256']] = value
    groups, statuses, phases = Counter(), Counter(), Counter()
    compared = canary_bytes = publications = refused = 0
    used = set()
    with gzip.open(trace_path, 'rt', encoding='utf-8') as stream:
        for index, (case, line) in enumerate(itertools.zip_longest(cases(), stream)):
            assert case is not None and line is not None
            row = json.loads(line)
            assert row['index'] == index and (row['group'], row['label']) == (case.group, case.label)
            before = tuple(values[key] for key in row['before'])
            after = tuple(values[key] for key in row['after'])
            used.update(row['before'] + row['after'])
            assert before == case.before
            wanted = expected(*before)
            assert row['raw_return'] == row['expected_raw_return'] == wanted['status']
            assert row['signed_return'] == wanted['signed_status'] == row['known_signed_status'] == case.known_status
            assert row['known_inode'] == case.known_inode
            if case.known_inode is not None:
                assert wanted.get('inode') == case.known_inode
            assert after == wanted['after'] and row['expected_phase'] == wanted['phase']
            actual_canaries = [bytes.fromhex(value) for value in row['canaries_after']]
            correct = [value for root in range(3)
                       for value in (bytes([0x91 + root]) * 32, bytes([0xa1 + root]) * 32)]
            assert row['canaries_before'] == row['canaries_after'] and actual_canaries == correct
            assert row['root_bytes_compared'] == sum(map(len, before))
            assert row['canary_bytes_compared'] == sum(map(len, actual_canaries)) == 192
            compared += row['root_bytes_compared']
            canary_bytes += row['canary_bytes_compared']
            publications += row['raw_return'] == 0
            refused += row['raw_return'] != 0
            groups[row['group']] += 1
            statuses[str(row['signed_return'])] += 1
            phases[row['expected_phase']] += 1
    assert used == set(values)
    return dict(status='PASS', records=sum(groups.values()), groups=dict(groups),
                signed_status_counts=dict(statuses), phases=dict(phases), publications=publications,
                refusals=refused, exact_root_bytes_compared=compared, canary_bytes_compared=canary_bytes,
                output_structure_bytes_compared=publications * STAT, evidence_root_blobs=len(values),
                evidence_uncompressed_root_bytes=sum(map(len, values.values())),
                authored_fixtures_reread=True, all_root_blobs_referenced=True,
                same_oracle_saved_trace_replay=True, additional_native_calls=0)


def input_paths(support=None):
    return sorted(set(prior.input_paths(support)) | {Path(__file__).resolve()})


def artifact_manifest(output):
    rows = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path.name not in ('report.json', 'artifact-manifest.json')}
    for name, row in rows.items():
        assert identity(output / name) == row
    target = output / 'artifact-manifest.json'
    write_json(target, dict(schema='heptakernel.newfstatat-host-artifacts.v1', files=rows,
                            members=len(rows), all_members_reread=True,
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
    report = dict(schema='heptakernel.native-vfs-newfstatat-host.v1', status='FAIL', output=str(output),
        export=EXPORT, root_bytes=[224, PAGE, 9024], syscalls_modelled=[262],
        interpreter=identity(Path(sys.executable).resolve()),
        scope=dict(finite_ordinary_functional_evidence=True, caller_owned_arrays=True,
            independent_register_path_dirfd_flag_precedence_model=True,
            attributed_existing_python_graph_pin_and_pure_history_reference=True,
            native_expectations_derived_from_outputs=False, runtime_integrated=False,
            actual_user_transport=False, guest_boots=0, guest_syscall_entries=0,
            raw_linux_reference_calls=0, privileged_executions=0, physical_memory_access=False,
            signal_fault_transport=False, protected_page_tests=False,
            separate_security_audit=False, full_linux_acceptance='HOLD'),
        raw_evidence=dict(format='gzip-json-lines-with-complete-content-addressed-root-blobs',
                          expected_values_are_not_substitutes_for_observed_buffers=True))
    trace_path, blob_path = output / 'calls.jsonl.gz', output / 'roots.jsonl.gz'
    try:
        # Every expected return and complete publication is checked before the
        # native library is loaded. The pure-only mode never imports its builder.
        report['pure_preflight'] = pure_preflight()
        write_json(output / 'pure-preflight.json', report['pure_preflight'])
        if args.pure_model_only:
            report['source_inputs'] = prior.snapshot_inputs(output, input_paths())
            prior.reread_inputs(output, report['source_inputs'])
            report.update(status='PASS', native_calls=0, all_inputs_reread=True)
        else:
            import vfs_newfstatat_support as support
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
            assert built['status'] == 'COMPILED' and support.EXPORT == EXPORT
            report['compiled_build_report'], report['compiled_build'] = identity(build_path), built
            (output / 'frozen-build-report.json').write_bytes(frozen_bytes)
            report['source_inputs'] = prior.snapshot_inputs(output, input_paths(support))
            original_object = Path(built['objects']['newfstatat']['path'])
            original_library = Path(built['graph']['linked']['path'])
            report['frozen_native_files'] = dict(object=identity(original_object), library=identity(original_library))
            copied_object, copied_library = output / 'newfstatat.o', output / 'newfstatat.so'
            copied_object.write_bytes(original_object.read_bytes())
            copied_library.write_bytes(original_library.read_bytes())
            for copied, key in ((copied_object, 'object'), (copied_library, 'library')):
                assert identity(copied)['sha256'] == report['frozen_native_files'][key]['sha256']
            function, report['executed_native'] = load_library(copied_library, copied_object)
            write_json(output / 'report.json', report)
            with gzip.open(trace_path, 'wt', encoding='utf-8', compresslevel=6) as trace, \
                    gzip.open(blob_path, 'wt', encoding='utf-8', compresslevel=6) as stream:
                report['campaign'] = native_campaign(function, trace, Blobs(stream))
            report['trace'], report['root_blobs'] = identity(trace_path), identity(blob_path)
            report['trace_replay'] = replay_trace(trace_path, blob_path)
            campaign, replay = report['campaign'], report['trace_replay']
            assert campaign['native_calls'] == replay['records'] == report['pure_preflight']['model_cases']
            for key in ('groups', 'signed_status_counts', 'phases', 'publications', 'refusals',
                        'exact_root_bytes_compared', 'canary_bytes_compared',
                        'output_structure_bytes_compared', 'evidence_root_blobs',
                        'evidence_uncompressed_root_bytes'):
                assert campaign[key] == replay[key], key
            for key in ('groups', 'signed_status_counts', 'phases'):
                assert campaign[key] == report['pure_preflight'][key], key
            address, native_text = function.loaded_text
            assert C.string_at(address, len(native_text)) == native_text
            support.verify(built)
            assert identity(build_path) == report['compiled_build_report']
            assert (output / 'frozen-build-report.json').read_bytes() == frozen_bytes
            for item in report['frozen_native_files'].values():
                assert identity(item['path']) == item
            assert identity(copied_object) == report['executed_native']['object']
            assert identity(copied_library) == report['executed_native']['shared_library']
            prior.reread_inputs(output, report['source_inputs'])
            report.update(status='PASS', native_calls=campaign['native_calls'],
                complete_loaded_text_reread=True, all_sources_tools_objects_reread=True,
                runtime_qualified=False, full_linux_acceptance='HOLD')
        assert identity(report['interpreter']['path']) == report['interpreter']
        report['artifact_manifest'] = artifact_manifest(output)
    except BaseException as error:
        report['error'] = repr(error)
        for name, path in (('partial_trace', trace_path), ('partial_root_blobs', blob_path)):
            if path.exists():
                report[name] = identity(path)
        raise
    finally:
        write_json(output / 'report.json', report)
    print(json.dumps(dict(status=report['status'], native_calls=report['native_calls'],
                          pure_cases=report['pure_preflight']['model_cases'],
                          report=str(output / 'report.json'), full_linux_acceptance='HOLD'), sort_keys=True))


if __name__ == '__main__':
    main()
