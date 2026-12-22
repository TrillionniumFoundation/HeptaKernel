#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-context reference for the resident HIA coordinator.

The linear payload/errno is supplied by independently authored raw-image cases
or the retained original debugfs bytes. This module never calls native code.
"""
from __future__ import annotations
import struct, sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('coordinator reference requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_linear_reference as linear
import test_ext2_dir_snapshot as model

MASK = (1 << 64) - 1
CONTEXT = 1312896
DIRECTORY = 128
DIRECTORY_LIMIT = 1048576
SLOTS = 1048704
SLOT_BYTES = 264192

def poison(length, salt=173):
    pattern = bytes((salt + 37 * i) & 255 for i in range(256))
    return (pattern * ((length + 255) // 256))[:length]

def context(inode=2, cursor=0, capacity=4096, *, salt=173):
    raw = bytearray(poison(CONTEXT, salt))
    struct.pack_into('<QQQ', raw, 0, inode, cursor, capacity)
    return bytes(raw)

def metadata(image):
    return (1024 << struct.unpack_from('<I', image, 1048)[0],
            struct.unpack_from('<I', image, 1024)[0],
            int(bool(struct.unpack_from('<I', image, 1120)[0] & 2)))

def oracle(image, before_context, before_output, *, linear_return, linear_payload):
    """Return (u64 result, all context bytes, all output bytes).

    Linear expectations are input facts, never derived from the tested mapper.
    Raw ext2 record parsing and emission use the original independent Python
    flat-record and dirent oracles, not native snapshot output.
    """
    if len(before_context) != CONTEXT:
        return (-22) & MASK, before_context, before_output
    inode, cursor, capacity = struct.unpack_from('<QQQ', before_context)
    if capacity > 2147483647 or capacity > len(before_output):
        return (-22) & MASK, before_context, before_output
    after = bytearray(before_context)
    struct.pack_into('<Q', after, 32, inode)
    if linear_return >= 1 << 63:
        assert linear_payload == b''
        return linear_return, bytes(after), before_output
    assert 0 < linear_return == len(linear_payload) <= DIRECTORY_LIMIT
    after[DIRECTORY:DIRECTORY + linear_return] = linear_payload
    block, inodes, feature = metadata(image)
    state = model.request(block, cursor, inodes, feature, 64, 0)
    after[40:88] = state
    count, snapshot_after, slots_after = model.oracle(linear_payload, state, bytes(after[SLOTS:]))
    after[40:88], after[SLOTS:] = snapshot_after, slots_after
    if count >= 1 << 63:
        return count, bytes(after), before_output
    if count == 0:
        struct.pack_into('<Q', after, 8, len(linear_payload))
        return 0, bytes(after), before_output
    live = [r for r in model.parse_directory(linear_payload, block, inodes)
            if r['inode'] and r['offset'] >= cursor]
    assert count == min(64, len(live))
    emission = struct.pack('<QQQQ', count, 0, live[0]['offset'], capacity)
    selected = model.selected_rows(linear_payload, state, count)
    code, emission_after, output_after = model.direct_dirent_oracle(selected, emission, before_output)
    after[88:120] = emission_after
    struct.pack_into('<Q', after, 8, struct.unpack_from('<Q', emission_after, 16)[0])
    return code, bytes(after), output_after

def case(name, image, payload, *, cursor=0, capacity=4096, inode=2,
         linear_return=None, before_context=None, output=None, origin='selected-raw-image-model'):
    if linear_return is None:
        linear_return = len(payload)
    if before_context is None:
        before_context = context(inode, cursor, capacity)
    if output is None:
        output = poison(capacity + 17, 211)
    return dict(name=name, image=image, context=before_context, output=output,
                linear_return=linear_return, linear_payload=payload, origin=origin)

def expected(row):
    return oracle(row['image'], row['context'], row['output'],
                  linear_return=row['linear_return'], linear_payload=row['linear_payload'])

def with_payload(payload, feature=1):
    """Place independently authored logical bytes in original permuted slots."""
    assert 0 < len(payload) <= DIRECTORY_LIMIT and len(payload) % 1024 == 0
    image, _, sites = linear.maximum_image()
    image = bytearray(image)
    struct.pack_into('<I', image, sites['root'] + 4, len(payload))
    struct.pack_into('<I', image, 1120, 2 if feature else 0)
    for index in range(len(payload) // 1024):
        physical = sites['data'][index]
        image[physical * 1024:(physical + 1) * 1024] = payload[index * 1024:(index + 1) * 1024]
    return bytes(image)

def tombstone_payload():
    return (model.one_block(1024, [(0, b'', 0), (11, b'a', 1), (0, b'deleted', 0)]) +
            model.one_block(1024, [(0, b'', 0), (11, b'second', 7), (2, b'z', 2), (0, b'tail', 0)]))

def selected_cases():
    excluded = {'exact-capacity', 'short-capacity', 'zero-capacity', 'request-short', 'request-long'}
    for row in linear.synthetic_cases():
        if row['name'] in excluded:
            continue
        code = row['expected_return']
        payload = row['expected_output'][:code] if code < 1 << 63 else b''
        yield case('mapper-' + row['name'], row['image'], payload,
                   inode=struct.unpack('<Q', row['request'])[0], linear_return=code,
                   origin='independent-linear-model')
    payload = tombstone_payload(); image = with_payload(payload)
    for length in (0, 31, CONTEXT - 1, CONTEXT + 1):
        yield case('context-shape-' + str(length), b'', b'', linear_return=(-5) & MASK,
                   before_context=poison(length), output=b'')
    for capacity in (33, 2147483648, MASK):
        yield case('control-capacity-' + str(capacity), b'', b'', linear_return=(-5) & MASK,
                   before_context=context(capacity=capacity), output=poison(32))
    for capacity in (0, 23, 24, 47, 48, 55, 56, 80, 4096):
        yield case('tombstone-prefix-capacity-' + str(capacity), image, payload, capacity=capacity)
    for cursor in (12, 24, 1024, 1036, 1052, 1064, 2048, 1, 2047, 2049, MASK):
        yield case('cursor-' + str(cursor), image, payload, cursor=cursor)
    for name, raw_name in [('empty', b''), ('slash', b'/'), ('nul-slash', b'a\0/b'),
                           ('nul-preserved', b'a\0b'), ('nonutf8', b'\xff\xfe'), ('long255', b'L' * 255)]:
        data = model.one_block(1024, [(0, b'', 0), (11, raw_name, 1), (0, b'tail', 0)])
        source = with_payload(data)
        yield case('first-name-' + name, source, data)
        if name in ('empty', 'slash', 'nul-slash'):
            data = model.one_block(1024, [(11, b'valid', 1), (11, raw_name, 1), (0, b'tail', 0)])
            yield case('prefix-then-name-' + name, with_payload(data), data)
    for feature in (0, 1):
        data = model.one_block(1024, [(11, b'unknown', 255), (11, b'symlink', 7), (0, b'tail', 0)])
        yield case('dtype-feature-' + str(feature), with_payload(data, feature), data)
    data = model.one_block(1024, [(0, b'/', 255), (0, b'', 0)])
    for cursor, capacity in ((0, 0), (0, 4096), (12, 0), (1024, 0)):
        yield case('all-deleted-%d-%d' % (cursor, capacity), with_payload(data), data,
                   cursor=cursor, capacity=capacity)
    bad = bytearray(payload); struct.pack_into('<H', bad, 1028, 0); bad = bytes(bad)
    for cursor in (0, 1, len(bad)):
        yield case('late-malformed-cursor-' + str(cursor), with_payload(bad), bad,
                   cursor=cursor, capacity=24)
    image, data, _ = linear.maximum_image()
    for cursor in (DIRECTORY_LIMIT - 1024, DIRECTORY_LIMIT - 1008, DIRECTORY_LIMIT):
        yield case('maximum-tail-cursor-' + str(cursor), image, data, cursor=cursor, capacity=64)

def control_cases():
    payload = tombstone_payload(); image = with_payload(payload)
    deleted = model.one_block(1024, [(0, b'', 0)])
    return {
        'commit_snapshot_end': case('partial-must-commit-emitter-cookie', image, payload, capacity=24),
        'keep_initial_tombstone': case('first-error-must-skip-tombstone', image, payload, capacity=0),
        'do_not_commit_eof': case('deleted-eof-must-advance', with_payload(deleted), deleted, capacity=0),
    }

def live_records(image, payload):
    block, inodes, feature = metadata(image)
    live = [row for row in model.parse_directory(payload, block, inodes) if row['inode']]
    return [dict(inode=row['inode'], name=model.encoded(row['name']), dtype=model.dtype(row['raw_type'], feature),
                 cookie=live[i + 1]['offset'] if i + 1 < len(live) else len(payload))
            for i, row in enumerate(live)]
