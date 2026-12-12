#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent one-page claim oracle for the disk-init user stack.

The input is the independent PMM result derived from firmware/module intervals,
never a native receipt. The existing interval/set allocator model predicts the
first-fit page and both count queries. A separate byte transition assertion
limits changes to one arena free-count word and the occupied bitmap bit.
No production source, compiler, linker binding, or guest page address supplies
an expected result. Physical frame contents remain outside this claim oracle.
"""
from __future__ import annotations

import struct
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('Stack claim reference qualification requires Python assertions')

import test_disk_init_pmm_reference as pmm_reference
import test_pmm_multi_arena as allocator

U64 = (1 << 64) - 1
PAGE, USER_STACK = 4096, 0x40002000
WORK_BYTES, METADATA_BYTES, RECEIPT_BYTES = 8192, 4096, 128
REQUEST_AT, REPLY_AT, STAGE_AT = 128, 160, 192
WINDOW_LOW, WINDOW_HIGH = 0xc01000, 0x4000000
MAGIC = int.from_bytes(b'HKSTK001', 'little')


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def reference(initial_pmm, *, initial_work=None, initial_metadata=None):
    """Exact claim roots from a successful independently constructed PMM pool.

    Private scratch may be dirty. Shape, a nonzero receipt, or stale official
    metadata produce the corresponding early refusal with every byte retained.
    This is not a model of arbitrary malformed native PMM admission records.
    """
    assert initial_pmm['status'] == 0
    expected_metadata = bytes(initial_pmm['metadata'])
    pmm_work = bytes(initial_pmm['work'])
    used = initial_pmm['used_metadata_bytes']
    assert len(expected_metadata) == METADATA_BYTES and len(pmm_work) == 12288
    assert 105 <= used <= METADATA_BYTES and not any(expected_metadata[used:])
    before = expected_metadata[:used]
    assert before == bytes(initial_pmm['packed_state']) == pmm_work[4416:4416 + used]
    assert pmm_work[:128] == bytes(initial_pmm['receipt'])
    work = bytes(WORK_BYTES) if initial_work is None else bytes(initial_work)
    metadata = expected_metadata if initial_metadata is None else bytes(initial_metadata)

    def refused(status):
        return dict(status=status & U64, signed_status=status, work=work,
                    metadata=metadata, receipt=work[:RECEIPT_BYTES], pmm_work=pmm_work,
                    initial_pmm_work_unchanged=True, publication_allowed=False,
                    private_scratch_may_change=False, allocations=0, frees=0)

    if len(work) != WORK_BYTES or len(metadata) != METADATA_BYTES:
        return refused(-22)
    if any(work[:RECEIPT_BYTES]) or metadata != expected_metadata:
        return refused(-16)
    rows = allocator.decode(before)
    assert rows is not None and len(rows) == initial_pmm['arena_count']
    free_before = sum(len(row['available']) for row in rows)
    assert free_before == initial_pmm['free_pages'] and free_before > 0
    assert all(not row['used'] and row['reserved'] == 0 for row in rows)
    assert all(WINDOW_LOW <= row['base'] < row['base'] + row['pages'] * PAGE <= WINDOW_HIGH for row in rows)
    query, allocate = words(2, 0, 0, 0), words(0, 1, 0, 0)
    status, before_reply, unchanged = allocator.model(query, 24, before)
    assert status == 0 and unchanged == before and before_reply == words(0, free_before, U64)
    status, allocate_reply, after = allocator.model(allocate, 24, before)
    assert status == 0
    allocation_status, physical_page, arena_index = struct.unpack('<3Q', allocate_reply)
    assert allocation_status == 0 and physical_page % PAGE == 0

    # Build the permitted transition from sets rather than accepting arbitrary
    # allocator result bytes as the expected official metadata.
    selected = next((index, row, min(row['available'])) for index, row in enumerate(rows) if row['available'])
    expected_index, row, page_index = selected
    assert arena_index == expected_index and physical_page == row['base'] + page_index * PAGE
    count_offset = row['start'] + 32
    bitmap_offset = row['start'] + 64 + page_index // 8
    bitmap_mask = 1 << (page_index % 8)
    transition = bytearray(before)
    struct.pack_into('<Q', transition, count_offset, len(row['available']) - 1)
    assert not transition[bitmap_offset] & bitmap_mask
    transition[bitmap_offset] |= bitmap_mask
    assert after == bytes(transition)
    permitted = set(range(count_offset, count_offset + 8)) | {bitmap_offset}
    changed_offsets = [index for index, pair in enumerate(zip(before, after)) if pair[0] != pair[1]]
    assert changed_offsets and set(changed_offsets) <= permitted
    assert before[bitmap_offset] ^ after[bitmap_offset] == bitmap_mask
    status, after_reply, unchanged = allocator.model(query, 24, after)
    free_after = free_before - 1
    assert status == 0 and unchanged == after and after_reply == words(0, free_after, U64)
    receipt = words(MAGIC, 1, physical_page, PAGE, USER_STACK, used,
                    arena_index, free_before, free_after, 1, 1,
                    WINDOW_LOW, WINDOW_HIGH, 0, 0, 0)
    changed_work = bytearray(work)
    for offset, data in ((REQUEST_AT, query), (REPLY_AT, after_reply), (STAGE_AT, after), (0, receipt)):
        changed_work[offset:offset + len(data)] = data
    return dict(status=0, signed_status=0, work=bytes(changed_work),
                metadata=after + metadata[used:], receipt=receipt, pmm_work=pmm_work,
                physical_page=physical_page, stack_physical=physical_page,
                virtual_page=USER_STACK, page_bytes=PAGE,
                arena_index=arena_index, page_index=page_index,
                free_before=free_before, free_after=free_after,
                used_metadata_bytes=used, packed_state=after,
                request=query, reply=after_reply, count_before_reply=before_reply,
                allocation_request=allocate, allocation_reply=allocate_reply,
                arena_free_count_offset=count_offset, bitmap_byte_offset=bitmap_offset,
                bitmap_bit_mask=bitmap_mask, changed_metadata_offsets=changed_offsets,
                provider_calls=3, allocations=1, frees=0,
                physical_page_contents_initialized=False,
                initial_pmm_work_unchanged=True, publication_allowed=True,
                private_scratch_may_change=False)


class ReferenceTests(unittest.TestCase):
    def pool(self, rows=None, modules=()):
        if rows is None:
            rows = [(0, WINDOW_HIGH + PAGE, 1, 1)]
        value = pmm_reference.reference(rows, modules)
        self.assertEqual(value['status'], 0)
        return value

    def test_window_first_page_and_exact_transition(self):
        pool = self.pool()
        result = reference(pool)
        self.assertEqual(result['physical_page'], WINDOW_LOW)
        self.assertEqual((result['free_before'], result['free_after']), (13311, 13310))
        self.assertEqual(result['metadata'][result['bitmap_byte_offset']], 1)
        allowed = set(range(result['arena_free_count_offset'], result['arena_free_count_offset'] + 8)) | {result['bitmap_byte_offset']}
        self.assertTrue(set(result['changed_metadata_offsets']) <= allowed)
        self.assertEqual(result['metadata'][result['used_metadata_bytes']:], bytes(METADATA_BYTES - result['used_metadata_bytes']))
        self.assertEqual(result['pmm_work'], pool['work'])

    def test_module_and_firmware_exclusions_choose_independent_page(self):
        rows = [(0, WINDOW_HIGH, 1, 1), (WINDOW_LOW + 4 * PAGE, 3 * PAGE, 2, 1)]
        pool = self.pool(rows, ((WINDOW_LOW, WINDOW_LOW + 2 * PAGE + 1),))
        result = reference(pool)
        self.assertEqual(result['physical_page'], WINDOW_LOW + 3 * PAGE)
        self.assertGreater(pool['arena_count'], 1)
        self.assertEqual(result['arena_index'], 0)
        self.assertEqual(result['free_after'], pool['free_pages'] - 1)

    def test_single_page_pool_becomes_empty(self):
        result = reference(self.pool([(WINDOW_LOW, PAGE, 1, 1)]))
        self.assertEqual((result['physical_page'], result['free_before'], result['free_after']), (WINDOW_LOW, 1, 0))
        self.assertEqual(result['reply'], words(0, 0, U64))

    def test_dirty_private_capacity_preserved(self):
        work = bytes(128) + bytes((index * 37 + 11) % 256 for index in range(WORK_BYTES - 128))
        result = reference(self.pool([(WINDOW_LOW, 9 * PAGE, 1, 1)]), initial_work=work)
        used = result['used_metadata_bytes']
        self.assertEqual(result['work'][184:192], work[184:192])
        self.assertEqual(result['work'][STAGE_AT + used:], work[STAGE_AT + used:])
        self.assertEqual(result['work'][STAGE_AT:STAGE_AT + used], result['metadata'][:used])
        self.assertEqual(result['work'][:128], result['receipt'])

    def test_stale_official_metadata_and_replay_refuse_unchanged(self):
        pool = self.pool()
        claimed = reference(pool)
        stale = reference(pool, initial_metadata=claimed['metadata'])
        replay = reference(pool, initial_work=claimed['work'], initial_metadata=claimed['metadata'])
        for result, work in ((stale, bytes(WORK_BYTES)), (replay, claimed['work'])):
            self.assertEqual(result['signed_status'], -16)
            self.assertEqual(result['work'], work)
            self.assertEqual(result['metadata'], claimed['metadata'])
            self.assertFalse(result['publication_allowed'])

    def test_wrong_root_size_refuses_unchanged(self):
        pool = self.pool()
        result = reference(pool, initial_work=bytes(WORK_BYTES - 1))
        self.assertEqual(result['signed_status'], -22)
        self.assertEqual(result['work'], bytes(WORK_BYTES - 1))
        self.assertEqual(result['metadata'], pool['metadata'])


if __name__ == '__main__':
    unittest.main()
