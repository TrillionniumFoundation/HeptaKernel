#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent finite import-start cases and complete-root expectations."""
from __future__ import annotations
import hashlib
from pathlib import Path
import stat
import struct

import ext2_vfs_host_support as resident

MASK = (1 << 64) - 1
SIZES = (4194304, 619, 9024)
COUNTERS = (0, 1, 255, 256, (1 << 32) - 1, 1 << 32, (1 << 63) - 1, 1 << 63, MASK - 1, MASK)
PHASES = (0, 3, 4, MASK)
PRESERVED = (*range(0, 16), *range(24, 56), *range(64, 512))
REQUEST = resident.import_request('/vfs/alpha.bin', '/vfs/beta.bin')
assert len(REQUEST) == 107 and len(PRESERVED) == 496


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def put(raw, at, value):
    struct.pack_into('<Q', raw, at, value & MASK)


def control(seed, label, counter=0, phase=3, request=REQUEST, raw=None):
    runtime = bytearray(hashlib.shake_256(seed + label.encode()).digest(512) if raw is None else raw)
    assert len(runtime) == 512 and len(request) == 107
    put(runtime, 16, phase)
    put(runtime, 56, counter)
    return bytes(runtime) + request


def shape_rows():
    rows = []
    for root, size in enumerate(SIZES):
        for value in (0, 1, size - 1, size + 1, 65536, (1 << 32) + size, (1 << 48) + size, (1 << 63) + size):
            values = list(SIZES)
            values[root] = value
            rows.append(tuple(values))
    assert len(rows) == len(set(rows)) == 24 and SIZES not in rows
    return rows


def request_rows():
    rows = []
    pairs = [
        ('reverse', '/vfs/beta.bin', '/vfs/alpha.bin'),
        ('missing', '/vfs/xxxxx.bin', '/vfs/beta.bin'),
        ('same-inode', '/vfs/beta.bin', '//vfs/beta.bin'),
        ('directory', '/vfs', '/' * 11 + 'vfs/beta.bin'),
        ('symlink', '/vfs/link', '/' * 6 + 'vfs/beta.bin'),
        ('oversize-first', '/vfs/oversize.bin', '/vfs/empty'),
        ('oversize-second', '/vfs/empty', '/vfs/oversize.bin'),
        ('sparse-empty', '/vfs/sparse.bin', '///vfs/empty'),
    ]
    for name, first, second in pairs:
        request = resident.import_request(first, second)
        assert len(request) == 107, (name, len(request))
        rows.append((name, request))
    for offset in range(107):
        request = bytearray(REQUEST)
        request[offset] ^= 0x80
        rows.append((f'request-bit-{offset}', bytes(request)))
    for packet in (16, 62):
        for offset, value in ((0, 0), (8, 1), (16, 1), (24, MASK)):
            request = bytearray(REQUEST)
            put(request, packet + offset, value)
            rows.append((f'header-{packet}-{offset}', bytes(request)))
    return rows


def cases(seed):
    rows = []
    def add(name, kind, *, count=0, phase=3, request=REQUEST, runtime=None, state=None, lengths=SIZES, disk='valid'):
        rows.append(dict(name=name, kind=kind, control=control(seed, name, count, phase, request, runtime),
                         state=bytes(9024) if state is None else state, lengths=tuple(lengths), disk=disk))
    for count in COUNTERS:
        for phase in PHASES:
            add(f'boundary-{count}-{phase}', 'boundary', count=count, phase=phase)
    for bit in range(64):
        add(f'carry-{bit}', 'carry', count=(1 << bit) - 1, phase=MASK)
    for offset in PRESERVED:
        raw = bytearray(512)
        raw[offset] = 1 + offset % 255
        add(f'preserved-{offset}', 'preserved-byte', count=offset, runtime=raw)
    for index in range(24):
        count = int.from_bytes(hashlib.shake_256(seed + f'count-{index}'.encode()).digest(8), 'little')
        add(f'random-{index}', 'random', count=count, phase=count ^ MASK)
    for index, lengths in enumerate(shape_rows()):
        add(f'shape-{index}', 'shape', count=MASK, lengths=lengths)
    busy_offsets = (0, 1, 255, 256, 383, 384, 767, 768, 783, 784, 4879, 4880, 4895, 4896, 8991, 8992, 9023)
    for offset in busy_offsets:
        state = bytearray(9024)
        state[offset] = 1 + offset % 255
        for disk in ('valid', 'bad-magic'):
            add(f'busy-{offset}-{disk}', 'busy', state=bytes(state), disk=disk, count=MASK)
    for name, request in request_rows():
        add(name, 'request', request=request, count=MASK)
    for disk in ('bad-magic', 'unclean', 'unsupported-incompat', 'zero-inodes'):
        add(disk, 'disk-refusal', disk=disk)
    assert len(rows) == len({row['name'] for row in rows})
    return rows


def disk_variants(original):
    assert len(original) == SIZES[0]
    rows = {'valid': bytes(original)}
    for name, offset, raw in (
        ('bad-magic', 1080, bytes(2)), ('unclean', 1082, bytes(2)),
        ('unsupported-incompat', 1120, struct.pack('<I', 0x40)), ('zero-inodes', 1064, bytes(4))):
        changed = bytearray(original)
        changed[offset:offset + len(raw)] = raw
        rows[name] = bytes(changed)
    return rows


def oracle_files(manifest):
    files = {}
    for path, metadata in manifest['metadata'].items():
        payload = None
        if stat.S_IFMT(metadata[1]) == stat.S_IFREG:
            row = manifest['files'][path]
            payload = Path(row['payload_path']).read_bytes()
            assert len(payload) == row['size'] and hashlib.sha256(payload).hexdigest() == row['sha256']
        files[path.encode()] = dict(inode=metadata[0], mode=metadata[1], payload=payload)
    return files


def _packet(packet, disk_kind, files):
    if len(packet) < 33 or len(packet) > 4128:
        return -22, None
    operation, offset, count, size = struct.unpack_from('<4Q', packet)
    path = packet[32:]
    if (operation, offset, count) != (1, 0, 0):
        return -22, None
    if size > 4096:
        return -36, None
    if size != len(path) or size == 0:
        return -22, None
    if not path.startswith(b'/') or b'\0' in path:
        return -22, None
    components = [part for part in path.split(b'/') if part and part != b'.']
    if any(len(part) > 255 or part == b'..' for part in components):
        return -22, None
    if disk_kind != 'valid':
        return (-5 if disk_kind in ('bad-magic', 'zero-inodes') else -95), None
    selected = files.get(b'/' + b'/'.join(components))
    if selected is None:
        return -2, None
    kind = stat.S_IFMT(selected['mode'])
    if kind == stat.S_IFDIR:
        return -21, None
    if kind == stat.S_IFLNK:
        return -40, None
    assert kind == stat.S_IFREG
    if len(selected['payload']) > 4096:
        return -27, None
    return 0, selected


def prediction(before_control, before_state, lengths, disk_kind, files):
    assert (len(before_control), len(before_state)) == SIZES[1:]
    if tuple(lengths) != SIZES:
        return (-22) & MASK, bytes(before_control), bytes(before_state)
    after_control = bytearray(before_control)
    put(after_control, 16, 4)
    put(after_control, 56, word(before_control, 56) + 1)
    if any(before_state):
        return (-16) & MASK, bytes(after_control), bytes(before_state)
    request = before_control[512:]
    first, second = struct.unpack_from('<2Q', request)
    if not 33 <= first <= 4128 or not 33 <= second <= 4128 or 16 + first + second != len(request):
        return (-22) & MASK, bytes(after_control), bytes(before_state)
    selected = []
    for packet in (request[16:16 + first], request[16 + first:]):
        error, file = _packet(packet, disk_kind, files)
        if error:
            return error & MASK, bytes(after_control), bytes(before_state)
        selected.append(file)
    if selected[0]['inode'] == selected[1]['inode']:
        return (-22) & MASK, bytes(after_control), bytes(before_state)
    expected = resident.imported_state(*(file['payload'] for file in selected))
    assert len(expected) == SIZES[2]
    return 0, bytes(after_control), expected
