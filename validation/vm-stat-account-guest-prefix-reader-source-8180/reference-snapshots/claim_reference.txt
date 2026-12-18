#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent six-frame ownership model for the initial user address space.

Only independent firmware/module PMM results supply the initial state. A set
allocator predicts each first-fit page, and a separate byte transition permits
exactly its occupied bit and arena free count. Physical contiguity is neither
required nor inferred. No production source, native receipt, or linker address
supplies expected physical ownership or frame contents.
"""
from __future__ import annotations

import struct
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('User memory claim reference requires Python assertions')

import test_disk_init_pmm_reference as pmm_reference
import test_pmm_multi_arena as allocator

U64 = (1 << 64) - 1
PAGE, COUNT = 4096, 6
NAMES = ('stack', 'code', 'data0', 'data1', 'data2', 'data3')
WORK_BYTES, METADATA_BYTES, RECEIPT_BYTES = 12288, 4096, 256
REQUEST_AT, REPLY_AT = 256, 288
CURRENT_AT, BEFORE_AT, STAGED_RECEIPT_AT = 320, 4416, 8512
WINDOW_LOW, WINDOW_HIGH = 0xc01000, 0x4000000
STACK_VA, CODE_VA, DATA_VA, LOADER_ALIAS = 0x40002000, 0x40000000, 0x40004000, 0x610000
MAGIC = int.from_bytes(b'HKUSR001', 'little')


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def reference(initial_pmm, *, initial_work=None, initial_metadata=None):
    """Return every final public and private byte for the bounded six claims.

    The pool input must be a successful independent PMM result. Root shape,
    nonzero receipt, and stale official metadata produce early refusals. An
    admitted pool with fewer than six free pages refuses before scratch writes.
    These cases preserve all roots; arbitrary native provider failures are not
    modeled as complete-work preservation.
    """
    assert initial_pmm['status'] == 0
    official = bytes(initial_pmm['metadata'])
    pool = bytes(initial_pmm['work'])
    used = initial_pmm['used_metadata_bytes']
    assert len(official) == METADATA_BYTES and len(pool) == 12288
    assert 105 <= used <= METADATA_BYTES and not any(official[used:])
    initial = official[:used]
    assert initial == bytes(initial_pmm['packed_state']) == pool[4416:4416 + used]
    assert pool[:128] == bytes(initial_pmm['receipt'])
    work = bytes(WORK_BYTES) if initial_work is None else bytes(initial_work)
    metadata = official if initial_metadata is None else bytes(initial_metadata)

    def refused(status):
        return dict(status=status & U64, signed_status=status, work=work,
            metadata=metadata, receipt=work[:RECEIPT_BYTES], pmm_work=pool,
            publication_allowed=False, private_scratch_may_change=False,
            physical_pages=[], arena_indices=[], provider_calls=0,
            allocations=0, frees=0, physical_page_contents_accessed=False)

    if len(work) != WORK_BYTES or len(metadata) != METADATA_BYTES:
        return refused(-22)
    if any(work[:RECEIPT_BYTES]) or metadata != official:
        return refused(-16)
    rows = allocator.decode(initial)
    assert rows is not None and len(rows) == initial_pmm['arena_count']
    assert all(not row['used'] and row['reserved'] == 0 for row in rows)
    assert all(WINDOW_LOW <= row['base'] < row['base'] + row['pages'] * PAGE <= WINDOW_HIGH for row in rows)
    free_before = sum(len(row['available']) for row in rows)
    assert free_before == initial_pmm['free_pages'] and 0 < free_before <= 13311
    if free_before < COUNT:
        return refused(-12)

    query, allocate = words(2, 0, 0, 0), words(0, 1, 0, 0)
    status, first_reply, unchanged = allocator.model(query, 24, initial)
    assert status == 0 and first_reply == words(0, free_before, U64) and unchanged == initial
    current = initial
    transitions, physical_pages, arena_indices, before_states, after_states = [], [], [], [], []
    allocation_replies = []
    for name in NAMES:
        previous = current
        decoded = allocator.decode(previous)
        assert decoded is not None
        selected_index, row, page_index = next((i, row, min(row['available'])) for i, row in enumerate(decoded) if row['available'])
        expected_pa = row['base'] + page_index * PAGE
        status, reply, following = allocator.model(allocate, 24, previous)
        assert status == 0 and reply == words(0, expected_pa, selected_index)
        count_offset = row['start'] + 32
        bitmap_offset = row['start'] + 64 + page_index // 8
        bitmap_mask = 1 << (page_index % 8)
        permitted = bytearray(previous)
        struct.pack_into('<Q', permitted, count_offset, len(row['available']) - 1)
        assert not permitted[bitmap_offset] & bitmap_mask
        permitted[bitmap_offset] |= bitmap_mask
        assert following == bytes(permitted)
        changed_offsets = [at for at, (old, new) in enumerate(zip(previous, following)) if old != new]
        assert set(changed_offsets) <= set(range(count_offset, count_offset + 8)) | {bitmap_offset}
        assert previous[bitmap_offset] ^ following[bitmap_offset] == bitmap_mask
        transitions.append(dict(name=name, physical_page=expected_pa, arena_index=selected_index,
            page_index=page_index, arena_free_before=len(row['available']), arena_free_after=len(row['available']) - 1,
            arena_free_count_offset=count_offset, bitmap_byte_offset=bitmap_offset,
            bitmap_bit_mask=bitmap_mask, changed_metadata_offsets=changed_offsets))
        before_states.append(previous); after_states.append(following)
        allocation_replies.append(reply)
        physical_pages.append(expected_pa); arena_indices.append(selected_index)
        current = following
    assert len(set(physical_pages)) == COUNT
    final_rows = allocator.decode(current)
    assert final_rows is not None
    actual_occupied = {row['base'] + page * PAGE for row in final_rows for page in row['used']}
    assert actual_occupied == set(physical_pages)
    assert sum(len(row['available']) for row in final_rows) == free_before - COUNT
    status, final_reply, unchanged = allocator.model(query, 24, current)
    free_after = free_before - COUNT
    assert status == 0 and final_reply == words(0, free_after, U64) and unchanged == current
    receipt = words(MAGIC, 1, COUNT, PAGE, used, len(rows), free_before, free_after,
        1, 2, WINDOW_LOW, WINDOW_HIGH, STACK_VA, CODE_VA, DATA_VA, LOADER_ALIAS,
        *physical_pages, *arena_indices, 0, 0, 0, 0)
    assert len(receipt) == RECEIPT_BYTES
    changed = bytearray(work)
    for offset, data in ((REQUEST_AT, query), (REPLY_AT, final_reply),
            (CURRENT_AT, current), (BEFORE_AT, before_states[-1]),
            (STAGED_RECEIPT_AT, receipt), (0, receipt)):
        changed[offset:offset + len(data)] = data
    changed_metadata_offsets = [at for at, (old, new) in enumerate(zip(initial, current)) if old != new]
    return dict(status=0, signed_status=0, work=bytes(changed), metadata=current + official[used:],
        receipt=receipt, staged_receipt=receipt, pmm_work=pool, packed_state=current,
        before_last_allocation=before_states[-1], physical_pages=physical_pages, arena_indices=arena_indices,
        page_names=list(NAMES), pages=dict(zip(NAMES, physical_pages)),
        free_before=free_before, free_after=free_after, used_metadata_bytes=used, arena_count=len(rows),
        request=query, reply=final_reply, count_before_reply=first_reply,
        allocation_request=allocate, allocation_replies=allocation_replies,
        transitions=transitions, changed_metadata_offsets=changed_metadata_offsets,
        current_stage_after_six_allocations=True, before_stage_after_five_allocations=True,
        provider_calls=8, allocations=COUNT, frees=0, publication_allowed=True,
        private_scratch_may_change=False, initial_pmm_work_unchanged=True,
        physical_contiguity_required=False, physical_page_contents_accessed=False,
        loader_alias=LOADER_ALIAS, loader_alias_bytes=5 * PAGE,
        user_virtual_pages=[STACK_VA, CODE_VA, *(DATA_VA + i * PAGE for i in range(4))])


class ReferenceTests(unittest.TestCase):
    def pool(self, rows=None, modules=()):
        if rows is None:
            rows = [(0, WINDOW_HIGH + PAGE, 1, 1)]
        result = pmm_reference.reference(rows, modules)
        self.assertEqual(result['status'], 0)
        return result

    def test_six_pages_receipt_order_and_free_count(self):
        pool = self.pool(); result = reference(pool)
        self.assertEqual(result['physical_pages'], [WINDOW_LOW + i * PAGE for i in range(COUNT)])
        self.assertEqual(result['arena_indices'], [0] * COUNT)
        self.assertEqual((result['free_before'], result['free_after']), (13311, 13305))
        self.assertEqual(struct.unpack('<32Q', result['receipt'])[16:22], tuple(result['physical_pages']))
        self.assertEqual(result['pmm_work'], pool['work'])
        self.assertEqual(result['provider_calls'], 8)

    def test_noncontiguous_six_arenas(self):
        pool = self.pool([(WINDOW_LOW + i * 3 * PAGE, PAGE, 1, 1) for i in range(COUNT)])
        result = reference(pool)
        self.assertEqual(result['physical_pages'], [WINDOW_LOW + i * 3 * PAGE for i in range(COUNT)])
        self.assertEqual(result['arena_indices'], list(range(COUNT)))
        self.assertEqual(result['free_after'], 0)

    def test_module_holes_and_window_end(self):
        pool = self.pool([(WINDOW_LOW, 16 * PAGE, 1, 1)],
            ((WINDOW_LOW + PAGE, WINDOW_LOW + 3 * PAGE), (WINDOW_LOW + 5 * PAGE, WINDOW_LOW + 8 * PAGE)))
        result = reference(pool)
        self.assertEqual(result['physical_pages'], [WINDOW_LOW + i * PAGE for i in (0, 3, 4, 8, 9, 10)])
        end = reference(self.pool([(WINDOW_HIGH - COUNT * PAGE, COUNT * PAGE, 1, 1)]))
        self.assertEqual(end['physical_pages'][-1], WINDOW_HIGH - PAGE)
        self.assertEqual(end['free_after'], 0)

    def test_short_pools_refuse_before_any_write(self):
        initial_work = bytes(RECEIPT_BYTES) + bytes([0xb6]) * (WORK_BYTES - RECEIPT_BYTES)
        for pages in range(1, COUNT):
            pool = self.pool([(WINDOW_LOW, pages * PAGE, 1, 1)])
            result = reference(pool, initial_work=initial_work)
            self.assertEqual(result['signed_status'], -12)
            self.assertEqual(result['work'], initial_work)
            self.assertEqual(result['metadata'], pool['metadata'])
            self.assertEqual(result['provider_calls'], 0)

    def test_dirty_capacity_tails_and_before_last_stage(self):
        pool = self.pool([(WINDOW_LOW, 9 * PAGE, 1, 1)])
        work = bytes(RECEIPT_BYTES) + bytes((i * 37 + 11) % 256 for i in range(WORK_BYTES - RECEIPT_BYTES))
        result = reference(pool, initial_work=work); used = result['used_metadata_bytes']; after = result['work']
        self.assertEqual(after[312:320], work[312:320])
        self.assertEqual(after[CURRENT_AT + used:BEFORE_AT], work[CURRENT_AT + used:BEFORE_AT])
        self.assertEqual(after[BEFORE_AT + used:STAGED_RECEIPT_AT], work[BEFORE_AT + used:STAGED_RECEIPT_AT])
        self.assertEqual(after[STAGED_RECEIPT_AT + RECEIPT_BYTES:], work[STAGED_RECEIPT_AT + RECEIPT_BYTES:])
        self.assertEqual(after[CURRENT_AT:CURRENT_AT + used], result['metadata'][:used])
        previous = allocator.decode(after[BEFORE_AT:BEFORE_AT + used])
        self.assertEqual(sum(len(row['used']) for row in previous), 5)
        self.assertEqual(after[STAGED_RECEIPT_AT:STAGED_RECEIPT_AT + RECEIPT_BYTES], result['receipt'])

    def test_replay_stale_and_shape_refuse_unchanged(self):
        pool = self.pool(); first = reference(pool)
        stale = reference(pool, initial_metadata=first['metadata'])
        replay = reference(pool, initial_work=first['work'], initial_metadata=first['metadata'])
        short = reference(pool, initial_work=bytes(WORK_BYTES - 1))
        for result in (stale, replay):
            self.assertEqual(result['signed_status'], -16)
            self.assertEqual(result['metadata'], first['metadata'])
            self.assertEqual(result['provider_calls'], 0)
        self.assertEqual(stale['work'], bytes(WORK_BYTES))
        self.assertEqual(replay['work'], first['work'])
        self.assertEqual(short['signed_status'], -22)
        self.assertEqual(short['work'], bytes(WORK_BYTES - 1))


if __name__ == '__main__':
    unittest.main()
