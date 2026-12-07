#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded file/iovec model; no HIA planner output is trusted."""
from copy import deepcopy

from test_guest_open_native import Model, U64, get, put, words

PAGE = 4096
PLAN = 8256
USER_MAX = (1 << 47) - PAGE
RW_MAX = 0x7ffff000
SIGNED_MAX = (1 << 63) - 1


def address_ok(address, length):
    return 0 <= address <= USER_MAX and 0 <= length <= USER_MAX - address


def import_vectors(page, pointer, count, base):
    """Two distinct import passes, including Linux's single-vector exception."""
    count &= 0xffffffff
    if count > 1024:
        return -22, ()
    if count == 0:
        return 0, ()
    if not address_ok(pointer, count * 16):
        return -14, ()
    vectors = []
    for i in range(count):
        offset = pointer + 16 * i - base
        if not 0 <= offset + 8 <= len(page) - 8:
            return -14, ()
        length = get(page, offset + 8)
        if not 0 <= offset <= len(page) - 8:
            return -14, ()
        address = get(page, offset)
        if length > SIGNED_MAX:
            return -22, ()
        vectors.append((address, length))
    total = 0
    for address, length in vectors:
        checked = min(length, RW_MAX) if count == 1 else length
        if not address_ok(address, checked):
            return -14, ()
        total += min(length, RW_MAX - total)
    return total, tuple(vectors)


def prepare_plan(op, page, pointer, count, base, cursor, size, flags):
    total, vectors = import_vectors(page, pointer, count, base)
    if total < 0:
        return total, None
    if total > SIGNED_MAX - cursor:
        return -22, None
    effective = min(PAGE, size if op and flags else cursor)
    limit = max(0, (PAGE if op else size) - effective)
    target = min(total, limit)
    if op and total and not target:
        return -28, None
    flat = bytearray()
    fault = 0
    for address, length in vectors:
        needed = min(length, target - len(flat))
        if not needed:
            continue
        offset = address - base
        available = min(needed, PAGE - offset) if 0 <= offset < PAGE else 0
        flat += page[offset:offset + available]
        if available < needed:
            if not flat:
                return -14, None
            fault = 1
            break
        if len(flat) == target:
            break
    amount = len(flat)
    result = bytearray(PLAN)
    put(result, 0, total, amount, count & 0xffffffff, op, fault, base, cursor, effective)
    for i, (address, length) in enumerate(vectors):
        put(result, 64 + 16 * i, address, length)
    if op:
        result[4160:4160 + amount] = flat
    return 0, bytes(result)


def scatter(page, vectors, data, base):
    """Use an immutable imported vector list, including for table overlap."""
    after = bytearray(page)
    consumed = 0
    for address, length in vectors:
        part = data[consumed:consumed + length]
        if part:
            offset = address - base
            after[offset:offset + len(part)] = part
            consumed += len(part)
        if consumed == len(data):
            break
    assert consumed == len(data)
    return bytes(after)


def operate(model, op, fd, page, pointer, count, base):
    fd &= 0xffffffff
    if fd >= 8 or model.fds[fd][1] is None:
        return -9, bytes(page)
    obj = model.fds[fd][1]
    desc = model.ofds[obj]
    if not desc[3] & (op + 1):
        return -9, bytes(page)
    inode = model.inodes[desc[1]]
    rc, plan = prepare_plan(op, page, pointer, count, base, desc[2], inode[1], desc[4])
    if rc:
        return rc, bytes(page)
    amount = get(plan, 8)
    if not amount:
        return 0, bytes(page)
    before = bytes(page)
    payload = plan[4160:4160 + amount] if op else b'?' * amount
    result, flat = model.operate(op + 3, fd, amount, user=payload)
    if result < 0:
        return result, before
    assert result == amount
    if op:
        return result, before
    _, vectors = import_vectors(before, pointer, count, base)
    return result, scatter(before, vectors, flat, base)


def rel(offset):
    return ('relative', offset)


def pointer(value, base):
    return base + value[1] if isinstance(value, tuple) else value & U64


def materialize(spec, base=0x600000):
    page = bytearray((i * 37 + 11) & 255 for i in range(PAGE))
    at = spec.get('table', 0)
    for i, (address, length) in enumerate(spec.get('vectors', ())):
        for off, value in ((at + 16 * i, pointer(address, base)),
                           (at + 16 * i + 8, length)):
            if 0 <= off <= PAGE - 8:
                put(page, off, value)
    for offset, data in spec.get('edits', ()):
        page[offset:offset + len(data)] = data
    ptr = pointer(spec.get('pointer', rel(at)), base)
    count = spec.get('count', len(spec.get('vectors', ())))
    return bytes(page), ptr, count


def initial(spec):
    model = Model()
    model.operate(0, 1, spec.get('mode', 3), spec.get('flags', 0))
    model.ofds[0][2] = spec.get('cursor', 0)
    size = spec.get('size', 6)
    data = bytes((i * 13 + 97) & 255 for i in range(size))
    model.inodes[0][1:] = [size, bytearray(data + bytes(PAGE - size))]
    return model


def cases():
    basic = [
        {'name': 'two-vectors', 'vectors': [(rel(768), 2), (rel(1024), 3)]},
        {'name': 'zero-segment', 'vectors': [(0, 0), (rel(768), 3), (0, 0)]},
        {'name': 'alias-data', 'vectors': [(rel(768), 3), (rel(768), 3)]},
        {'name': 'overlap-data', 'vectors': [(rel(768), 4), (rel(770), 2)]},
        {'name': 'table-overlap', 'vectors': [(rel(16), 16), (rel(768), 5)], 'size': 64},
        {'name': 'unaligned-table', 'table': 17, 'vectors': [(rel(768), 3), (rel(1024), 2)]},
        {'name': 'partial-next-vector', 'vectors': [(rel(768), 3), (rel(4096), 2)], 'size': 64},
        {'name': 'partial-in-vector', 'vectors': [(rel(4094), 4)], 'size': 64},
        {'name': 'partial-after-empty', 'vectors': [(0, 0), (rel(4095), 8), (rel(768), 3)], 'size': 64},
        {'name': 'first-data-fault', 'vectors': [(rel(-1), 1), (rel(768), 4)]},
        {'name': 'import-before-copy', 'vectors': [(rel(768), 3), (1 << 63, 1)]},
        {'name': 'zero-invalid-base', 'vectors': [(1 << 63, 0), (rel(768), 1)]},
        {'name': 'negative-later-length', 'vectors': [(1 << 63, 1), (rel(768), 1 << 63)]},
        {'name': 'negative-before-table-fault', 'table': 4080, 'vectors': [(rel(768), 1 << 63)], 'count': 2},
        {'name': 'base-word-before-negative', 'pointer': rel(-8), 'count': 1, 'edits': [(0, words(1 << 63))]},
        {'name': 'table-length-word-fault', 'table': 4088, 'vectors': [(rel(768), 1)], 'count': 1},
        {'name': 'table-later-fault', 'table': 4080, 'vectors': [(rel(768), 1)], 'count': 2},
        {'name': 'zero-count-null', 'pointer': 0, 'count': 0},
        {'name': 'zero-count-invalid', 'pointer': U64, 'count': 0},
        {'name': 'too-many-before-pointer', 'pointer': U64, 'count': 1025},
        {'name': 'negative-count', 'pointer': 0, 'count': U64},
        {'name': 'high-count-ignored', 'vectors': [(rel(768), 2)], 'count': (7 << 32) | 1},
        {'name': 'high-zero-count', 'pointer': U64, 'count': 1 << 32},
        {'name': 'nine-vectors', 'vectors': [(rel(768 + i), 1) for i in range(9)], 'size': 64},
        {'name': '256-empty-vectors', 'vectors': [(0, 0)] * 256},
        {'name': '257-table-fault', 'vectors': [(0, 0)] * 256, 'count': 257},
        {'name': '1024-table-fault', 'vectors': [(0, 0)] * 256, 'count': 1024},
        {'name': 'single-huge-clamp', 'vectors': [(rel(768), SIGNED_MAX)], 'size': 6},
        {'name': 'multi-huge-range', 'vectors': [(rel(768), SIGNED_MAX), (0, 0)]},
        {'name': 'eof-before-data', 'vectors': [(rel(4096), 1)], 'cursor': 6},
        {'name': 'eof-before-later-data', 'vectors': [(rel(768), 6), (rel(4096), 1)]},
        {'name': 'eof-still-imports', 'vectors': [(1 << 63, 0)], 'cursor': 6},
        {'name': 'logical-cursor-overflow', 'vectors': [(rel(768), 3)], 'cursor': SIGNED_MAX - 1},
        {'name': 'zero-near-max-cursor', 'vectors': [(0, 0)], 'cursor': SIGNED_MAX},
        {'name': 'fd-before-count', 'fd': -1, 'pointer': U64, 'count': 1025},
        {'name': 'fd-before-pointer', 'fd': -1, 'pointer': U64, 'count': 1},
        {'name': 'fd-before-zero', 'fd': -1, 'pointer': U64, 'count': 0},
        {'name': 'fd-high-bits', 'fd': (9 << 32), 'vectors': [(rel(768), 2)]},
    ]
    result = []
    for op in (0, 1):
        for spec in basic:
            copy = deepcopy(spec)
            copy['op'] = op
            copy['name'] = ('writev-' if op else 'readv-') + copy['name']
            # Writes at the finite end and giant positions are profile limits.
            copy['oracle'] = not (op and (copy.get('cursor', 0) >= PAGE or
                copy['name'].endswith('single-huge-clamp')))
            result.append(copy)
        for count in (0, 1, 1025):
            result.append({'name': f'mode-before-{op}-{count}', 'op': op,
                           'mode': 1 if op else 2, 'pointer': U64, 'count': count})
    for flags in (0, 1024):
        for cursor in (0, 2, 4094, 4096, 8192):
            result.append({'name': f'bounded-write-{flags}-{cursor}', 'op': 1,
                'flags': flags, 'cursor': cursor, 'size': 4094,
                'vectors': [(rel(768), 3), (rel(4096), 2)], 'oracle': False})
    result.extend([
        {'name': 'append-zero-keeps-cursor', 'op': 1, 'flags': 1024, 'cursor': 2, 'vectors': [(0, 0)]},
        {'name': 'append-positive-prefix', 'op': 1, 'flags': 1024, 'cursor': 2,
         'vectors': [(rel(768), 3), (rel(4096), 2)]},
        {'name': 'full-total-before-append', 'op': 1, 'flags': 1024,
         'cursor': SIGNED_MAX - 1, 'vectors': [(rel(768), 3)]},
    ])
    return result
