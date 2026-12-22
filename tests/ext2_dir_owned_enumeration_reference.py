#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent tuple model for the resident probe/replay directory protocol.

This module imports no HIA author or instruction walker.  Filesystem behavior
comes from the original independent raw-directory and canonical-FD models.
"""
from __future__ import annotations
import struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests')]
import ext2_dir_fd_owner_reference as fd

MASK = (1 << 64) - 1
CONTEXT, SYSTEM = 1336192, 122880
PROTOCOL, PROTOCOL_BYTES = 18784, 416
AUTHORITY, AUTHORITY_BYTES, BACKUP, TRANSFER = 128, 18560, 81920, 66016
STAGE, COORD, SLOTS, SLOT_BYTES = 19200, 23296, 1072000, 4128
MAGIC = int.from_bytes(b'DIRENUM1', 'little')
PROBE, REPLAY = 'native_ext2_dir_owned_probe', 'native_ext2_dir_owned_replay'
READY, PROBING, REPLAYING, DONE, FATAL = 1, 2, 3, 4, 5
FIELDS = dict(magic=0, version=8, phase=16, sequence=24, candidate_result=32,
    original_cursor=40, candidate_cursor=48, ofd_index=56, original_generation=64,
    candidate_generation=72, completed_bytes=80, copy_fault=88, expected_cursor=96,
    replay_result=104, replay_cursor=112, linux_result=120, fatal_reason=128,
    image_length=136, emitted_record_count=144, first_live_cursor=152, raw_original_count=160)
get, put, poison = fd.get, fd.put, fd.poison

def pget(raw, name):
    return get(raw, PROTOCOL + FIELDS[name])

def pput(raw, **values):
    for name, value in values.items():
        put(raw, PROTOCOL + FIELDS[name], value)

def with_protocol_zero(raw):
    after = bytearray(raw); after[PROTOCOL:PROTOCOL + PROTOCOL_BYTES] = bytes(PROTOCOL_BYTES)
    return bytes(after)

def system(salt=71):
    return poison(SYSTEM, salt)

def protocol(raw):
    part = raw[PROTOCOL:PROTOCOL + PROTOCOL_BYTES]
    if part == bytes(PROTOCOL_BYTES):
        return 'FRESH'
    if (get(part) != MAGIC or get(part, 8) != 1 or get(part, 24) == 0
            or get(part, 16) not in (READY, PROBING, REPLAYING, DONE, FATAL)
            or any(part[168:192]) or any(part[320:416])):
        return 'INVALID'
    return get(part, 16)

def selected(raw):
    descriptor = get(raw, 24) & 0xffffffff
    if descriptor >= 8:
        return MASK, 0, 0
    number = get(raw, fd.STATE + descriptor * 32 + 8)
    if not 1 <= number <= 8:
        return MASK, 0, 0
    index = number - 1
    return index, get(raw, fd.STATE + 384 + index * 48 + 16), get(raw, fd.STATE + 384 + index * 48)

def at_index(raw, index):
    if index == MASK:
        return 0, 0
    return get(raw, fd.STATE + 384 + index * 48 + 16), get(raw, fd.STATE + 384 + index * 48)

def live_rows(image, payload, cursor):
    block, inodes, feature = fd.coordinator.metadata(image)
    rows = [r for r in fd.coordinator.model.parse_directory(payload, block, inodes)
            if r['inode'] and r['offset'] >= cursor]
    return [dict(inode=r['inode'], name=r['name'], dtype=fd.coordinator.model.dtype(r['raw_type'], feature),
                 offset=r['offset'], cookie=rows[i + 1]['offset'] if i + 1 < len(rows) else len(payload),
                 reclen=((20 + len(r['name']) + 7) // 8) * 8)
            for i, r in enumerate(rows[:64])]

def probe(image, before_owner, before_system, *, linear_return, linear_payload):
    if len(before_owner) != CONTEXT or len(before_system) != SYSTEM:
        return -22 & MASK, before_owner, before_system
    phase = protocol(before_owner)
    if phase == 'INVALID':
        return -22 & MASK, before_owner, before_system
    if phase not in ('FRESH', DONE):
        return -16 & MASK, before_owner, before_system
    sequence = 0 if phase == 'FRESH' else pget(before_owner, 'sequence')
    if sequence == MASK:
        return -75 & MASK, before_owner, before_system
    if get(before_owner) != 217:
        return -22 & MASK, before_owner, before_system
    raw = bytearray(with_protocol_zero(before_owner)); stage = bytearray(before_system)
    index, cursor, generation = selected(before_owner)
    pput(raw, magic=MAGIC, version=1, phase=PROBING, sequence=sequence + 1,
         image_length=len(image), raw_original_count=get(raw, 40), ofd_index=index,
         original_cursor=cursor, original_generation=generation)
    raw[PROTOCOL + 192:PROTOCOL + 320] = before_owner[:128]
    stage[BACKUP:BACKUP + AUTHORITY_BYTES] = before_owner[AUTHORITY:AUTHORITY + AUTHORITY_BYTES]
    result, after, output = fd.oracle(fd.DISPATCH, image, bytes(raw),
        bytes(stage[TRANSFER:TRANSFER + 4096]), linear_return=linear_return, linear_payload=linear_payload)
    raw = bytearray(after); stage[TRANSFER:TRANSFER + 4096] = output
    final_cursor, final_generation = at_index(raw, index)
    pput(raw, candidate_result=result, candidate_cursor=final_cursor, candidate_generation=final_generation)
    if result == 0 or result >= 1 << 63:
        pput(raw, phase=DONE, linux_result=result)
        return 0, bytes(raw), bytes(stage)
    rows = live_rows(image, linear_payload, cursor)
    count = get(raw, COORD + 96)
    assert 0 < count <= len(rows) and sum(row['reclen'] for row in rows[:count]) == result
    pput(raw, emitted_record_count=count, first_live_cursor=rows[0]['offset'])
    raw[AUTHORITY:AUTHORITY + AUTHORITY_BYTES] = stage[BACKUP:BACKUP + AUTHORITY_BYTES]
    pput(raw, phase=READY)
    return 1, bytes(raw), bytes(stage)

def copy_result(raw, completed, fault):
    changed = bytearray(raw); pput(changed, completed_bytes=completed, copy_fault=int(fault))
    return bytes(changed)

def candidate_records(image, raw, payload):
    """Validate the declared emitted prefix using independent filesystem rows."""
    result, count = pget(raw, 'candidate_result'), pget(raw, 'emitted_record_count')
    if not 0 < result <= 4096 or not 0 < count <= 64:
        return None
    try:
        rows = live_rows(image, payload, pget(raw, 'original_cursor'))
    except (ValueError, AssertionError, struct.error):
        return None
    if count > len(rows) or sum(row['reclen'] for row in rows[:count]) != result:
        return None
    if pget(raw, 'first_live_cursor') != rows[0]['offset'] or pget(raw, 'candidate_cursor') != rows[count - 1]['cookie']:
        return None
    used = 0
    for index, row in enumerate(rows[:count]):
        slot = SLOTS + index * SLOT_BYTES
        expected_slot = struct.pack('<QQIIQ', row['inode'], row['cookie'], len(row['name']), row['dtype'], 0)
        if raw[slot:slot + 32] != expected_slot or raw[slot + 32:slot + 33 + len(row['name'])] != row['name'] + b'\0':
            return None
        record = struct.pack('<QQHB', row['inode'], row['cookie'], row['reclen'], row['dtype']) + row['name'] + b'\0'
        if raw[STAGE + used:STAGE + used + len(record)] != record:
            return None
        used += row['reclen']
    return rows[:count]

def replay(image, before_owner, before_system, *, linear_return, linear_payload):
    if len(before_owner) != CONTEXT or len(before_system) != SYSTEM:
        return -22 & MASK, before_owner, before_system
    phase = protocol(before_owner)
    if phase in ('INVALID', 'FRESH'):
        return -22 & MASK, before_owner, before_system
    if phase != READY:
        return -16 & MASK, before_owner, before_system
    raw, stage = bytearray(before_owner), bytearray(before_system)
    if (raw[:128] != raw[PROTOCOL + 192:PROTOCOL + 320]
            or pget(raw, 'image_length') != len(image) or pget(raw, 'raw_original_count') != get(raw, 40)):
        return -22 & MASK, before_owner, before_system
    if raw[AUTHORITY:AUTHORITY + AUTHORITY_BYTES] != stage[BACKUP:BACKUP + AUTHORITY_BYTES]:
        return -5 & MASK, before_owner, before_system
    index, cursor, generation = selected(raw)
    if (index != pget(raw, 'ofd_index') or cursor != pget(raw, 'original_cursor')
            or generation != pget(raw, 'original_generation') or index == MASK
            or any(pget(raw, name) for name in ('expected_cursor', 'replay_result', 'replay_cursor', 'linux_result', 'fatal_reason'))):
        return -22 & MASK, before_owner, before_system
    rows = candidate_records(image, raw, linear_payload)
    result, complete, fault = (pget(raw, name) for name in ('candidate_result', 'completed_bytes', 'copy_fault'))
    boundaries = [0]
    if rows:
        for row in rows:
            boundaries.append(boundaries[-1] + row['reclen'])
    if (rows is None or fault not in (0, 1) or complete not in boundaries
            or fault == 0 and complete != result or fault == 1 and complete >= result):
        return -22 & MASK, before_owner, before_system
    final_generation = generation + int(pget(raw, 'candidate_cursor') != cursor)
    if final_generation > MASK or pget(raw, 'candidate_generation') != final_generation:
        return -22 & MASK, before_owner, before_system
    expected_cursor = rows[boundaries.index(complete) - 1]['cookie'] if complete else rows[0]['offset']
    pput(raw, phase=REPLAYING, expected_cursor=expected_cursor)
    put(raw, 40, pget(raw, 'raw_original_count') if complete == result else complete)
    returned, after, output = fd.oracle(fd.DISPATCH, image, bytes(raw), bytes(stage[TRANSFER:TRANSFER + 4096]),
        linear_return=linear_return, linear_payload=linear_payload)
    raw = bytearray(after); stage[TRANSFER:TRANSFER + 4096] = output
    put(raw, 40, pget(raw, 'raw_original_count'))
    observed_cursor, _ = at_index(raw, index)
    pput(raw, replay_result=returned, replay_cursor=observed_cursor)
    expected_return = result if complete == result else complete if complete else -22 & MASK
    if returned != expected_return or observed_cursor != expected_cursor:
        pput(raw, phase=FATAL, fatal_reason=4, linux_result=-5)
        return -5 & MASK, bytes(raw), bytes(stage)
    pput(raw, phase=DONE, linux_result=complete if complete else -14)
    return 0, bytes(raw), bytes(stage)

def expected(exported, image, owner, system, *, linear_return, linear_payload):
    return (probe if exported == PROBE else replay)(image, owner, system,
        linear_return=linear_return, linear_payload=linear_payload)
