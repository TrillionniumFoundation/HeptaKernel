#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Public syscall sequence and a separate inode/OFD/user-page expectation model."""
from copy import deepcopy

from test_guest_open_native import get, put, words
from test_guest_open_seek_native import Model
from vfs_iovec_model import (PAGE, SIGNED_MAX, U64, cases, materialize,
                            operate as iov_operate, prepare_plan, rel)

BASE = 0x600000


def opening(name, flags):
    return {'kind': 'open', 'name': f'open-{name}-{flags}', 'file': name, 'flags': flags}


def seeking(fd, offset, whence=0):
    return {'kind': 'seek', 'name': f'seek-{fd}-{offset}-{whence}', 'fd': fd,
            'offset': offset, 'whence': whence}


def vectored(name, op, fd, vectors=(), **fields):
    return {'kind': 'iov', 'name': name, 'op': op, 'fd': fd, 'vectors': vectors, **fields}


SCENARIO = [
    opening('alpha', 2 | 524288), opening('alpha', 2),
    {'kind': 'dup', 'name': 'dup-shared-alpha', 'fd': 0},
    vectored('initial-readv', 0, 0, [(rel(768), 2), (rel(1024), 1)]),
    vectored('independent-readv-overlap', 0, 1, [(rel(768), 2), (rel(769), 2)]),
    vectored('shared-writev', 1, 2, [(rel(768), 2), (rel(1024), 22)],
             edits=[(768, b'XY'), (1024, b'Z!abcdefghijklmnopqrst')]),
    seeking(1, 0),
    vectored('observe-shared-inode', 0, 1, [(rel(768), 4), (rel(1024), 24)]),
    seeking(2, 1),
    vectored('read-positive-prefix', 0, 0, [(rel(768), 2), (0x700000, 4)]),
    vectored('write-positive-prefix', 1, 2, [(rel(768), 2), (0x700000, 5)], edits=[(768, b'+-')]),
    seeking(1, 0),
    vectored('observe-written-prefix', 0, 1, [(rel(768), 3), (rel(1024), 5)]),
    seeking(0, 0),
    vectored('read-overwrites-next-vector', 0, 0, [(rel(16), 16), (rel(768), 8)]),
    seeking(0, 0),
    vectored('read-repeated-pointer', 0, 0, [(rel(768), 2), (0, 0), (rel(768), 2)]),
]

# Import errors and real pointer/count ABI details are exercised in both directions.
SELECTED = ('zero-segment', 'unaligned-table', 'first-data-fault',
    'import-before-copy', 'zero-invalid-base', 'negative-later-length',
    'negative-before-table-fault', 'base-word-before-negative',
    'table-length-word-fault', 'table-later-fault', 'zero-count-null',
    'zero-count-invalid', 'too-many-before-pointer', 'negative-count',
    'high-count-ignored', 'high-zero-count', 'nine-vectors', '256-empty-vectors',
    '257-table-fault', '1024-table-fault', 'fd-before-count', 'fd-before-pointer',
    'fd-before-zero', 'fd-high-bits')
for op in (0, 1):
    prefix = 'writev-' if op else 'readv-'
    lookup = {s['name']: s for s in cases()}
    for name in SELECTED:
        spec = deepcopy(lookup[prefix + name])
        spec.update(kind='iov', fd=spec.get('fd', 0))
        spec.pop('oracle', None)
        SCENARIO.append(spec)

SCENARIO += [
    opening('beta', 1), opening('beta', 0),
    vectored('read-mode-before-count', 0, 3, pointer=U64, count=1025),
    vectored('read-mode-before-zero', 0, 3, pointer=U64, count=0),
    vectored('write-mode-before-count', 1, 4, pointer=U64, count=1025),
    vectored('write-mode-before-zero', 1, 4, pointer=U64, count=0),
    opening('alpha', 2 | 1024), seeking(5, 2),
    vectored('append-zero-keeps-position', 1, 5, [(0, 0)]),
    vectored('append-prefix-keeps-prefix', 1, 5, [(rel(768), 3), (0x700000, 4)], edits=[(768, b'END')]),
    seeking(1, -3, 2),
    vectored('read-appended-prefix', 0, 1, [(rel(768), 1), (rel(1024), 3)]),
    vectored('eof-does-not-touch-data', 0, 1, [(0x700000, 7)]),
    vectored('eof-still-imports-address', 0, 1, [(1 << 63, 0)]),
    seeking(0, SIGNED_MAX - 1),
    vectored('full-count-overflow-before-prefix', 0, 2, [(rel(768), 1), (0x700000, 3)]),
    vectored('zero-at-large-cursor', 0, 0, pointer=U64, count=0),
    seeking(5, SIGNED_MAX - 1),
    vectored('full-count-overflow-before-append', 1, 5, [(rel(768), 1), (0x700000, 3)]),
    seeking(0, 0),
    vectored('large-single-clamp-read', 0, 0, [(rel(768), SIGNED_MAX)]),
    vectored('large-multi-range-error', 0, 0, [(rel(768), SIGNED_MAX), (0, 0)]),
]

LINUX_PREFIX = len(SCENARIO)
SCENARIO += [
    seeking(0, 4094),
    vectored('finite-capacity-stops-before-bad-vector', 1, 2,
             [(rel(768), 2), (0x700000, 2)], edits=[(768, b'QQ')]),
    vectored('finite-capacity-no-space', 1, 0, [(0x700000, 1)]),
    vectored('zero-at-finite-capacity', 1, 0, pointer=U64, count=0),
    seeking(1, 4093),
    vectored('eof-stops-before-bad-vector', 0, 1, [(rel(768), 3), (0x700000, 2)]),
    *[{'kind': 'close', 'name': f'close-{i}', 'fd': i} for i in range(6)],
]


def before_page(row, base=BASE):
    if row['kind'] == 'iov':
        return materialize(row, base)[0]
    page = bytearray(b'Z' * PAGE)
    if row['kind'] == 'open':
        data = row['file'].encode() + b'\0'
        page[256:256 + len(data)] = data
    return bytes(page)


def abi(row, base=BASE):
    kind = row['kind']
    if kind == 'open': return 257, -100, base + 256, row['flags']
    if kind == 'dup': return 32, row['fd'], 0, 0
    if kind == 'close': return 3, row['fd'], 0, 0
    if kind == 'seek': return 8, row['fd'], row['offset'], row['whence']
    _, pointer, count = materialize(row, base)
    return 19 + row['op'], row['fd'], pointer, count


def advance(before, row, page, base=BASE, control='ok'):
    model = deepcopy(before)
    kind = row['kind']
    if kind == 'open':
        flags = row['flags']
        result, _ = model.operate(0, 1 if row['file'] == 'alpha' else 2,
                                   (flags & 3) + 1, flags & 1024, int(bool(flags & 524288)))
        return result, model, page
    if kind in ('dup', 'close'):
        result, _ = model.operate(1 if kind == 'dup' else 2, row['fd'])
        return result, model, page
    if kind == 'seek':
        result, _ = model.operate(7, row['fd'], row['offset'], row['whence'])
        return result, model, page
    _, fd, pointer, count = abi(row, base)
    result, user = iov_operate(model, row['op'], fd, page, pointer, count, base)
    if result > 0:
        desc = before.ofds[before.fds[fd & 0xffffffff][1]]
        inode = before.inodes[desc[1]]
        _, plan = prepare_plan(row['op'], page, pointer, count, base, desc[2], inode[1], desc[4])
        if control == 'discard-positive-prefix' and get(plan, 32):
            return -14, deepcopy(before), page
        if control in ('plan-tail', 'owner-tail') or control == 'ram-byte' and not row['op']:
            return -5, deepcopy(before), page
        if control in ('omit-scatter-byte', 'skip-preview') and not row['op']:
            user = page
        if control == 'omit-gather-byte' and row['op']:
            offset = get(plan, 56)
            model.inodes[desc[1]][2][offset:offset + result] = bytes(result)
    if control == 'negative-length-admitted' and 'negative-later-length' in row['name']:
        assert result == -22
        return -14, deepcopy(before), page
    return result, model, user


def observations(control='ok'):
    model, correct = Model(), Model()
    result = []
    for index, row in enumerate(SCENARIO):
        page = before_page(row)
        want, correct, expected_user = advance(correct, row, page)
        before = model.encode()
        actual, model, actual_user = advance(model, row, page, control=control)
        observable_mismatch = (actual, actual_user) != (want, expected_user)
        result.append({'index': index, 'row': row, 'abi': abi(row), 'expected': want,
                       'result': actual, 'before': before, 'after': model.encode(),
                       'user_before': page, 'user_after': actual_user,
                       'canonical_differs': model.encode() != correct.encode(),
                       'observable_mismatch': observable_mismatch})
        if observable_mismatch:
            break
    if control == 'ok':
        assert len(result) == len(SCENARIO) and not result[-1]['observable_mismatch']
    else:
        assert result[-1]['observable_mismatch'], control
    return result
