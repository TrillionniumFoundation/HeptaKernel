#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte/interval oracle for the bounded disk-init PMM owner.

The guest observer supplies firmware rows and module (start, end) pairs parsed
from the actual Multiboot buffers. The host campaign can instead use
``boot_fixture`` and ``model`` to exercise the retained boot-work contract.
No production source, native receipt, compiler, or build helper supplies an
expected result. Discovery uses sorted interval union/subtraction; the HIA
provider uses an endpoint sweep. Packing below follows the public HKMA0001 ABI.

The unchanged independent Python models in test_pmm_multi_init.py and
test_pmm_multi_arena.py are used only by the cross-check test at the end.
"""
from __future__ import annotations

import random
import struct
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('PMM reference qualification requires Python assertions')

MASK = (1 << 64) - 1
PAGE = 4096
BOOT_BYTES, WORK_BYTES, METADATA_BYTES, RECEIPT_BYTES = 16384, 12288, 4096, 128
WINDOW_LOW, WINDOW_HIGH = 0xc01000, 0x4000000
WINDOW_PAGES = (WINDOW_HIGH - WINDOW_LOW) // PAGE
BOOT_MAGIC = int.from_bytes(b'HBMI0002', 'little')
RECEIPT_MAGIC = int.from_bytes(b'HKPMM001', 'little')
LAYOUT_MAGIC = int.from_bytes(b'HKMA0001', 'little')
ARENA_MAGIC = 3552580688320940353
REQUEST_AT, INIT_REPLY_AT, COUNT_REQUEST_AT, COUNT_REPLY_AT, STAGE_AT = 128, 4320, 4352, 4384, 4416
FIXED = ((0x3ff000, 0x40a000), (0x4ff000, 0x501000), (0x7ff000, 0xc01000))


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


class Refusal(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__(status)


def require(condition, status=-22):
    if not condition:
        raise Refusal(status)


def _union(spans):
    result = []
    for left, right in sorted(spans):
        if left >= right:
            continue
        if result and left <= result[-1][1]:
            result[-1] = result[-1][0], max(result[-1][1], right)
        else:
            result.append((left, right))
    return result


def _subtract(available, excluded):
    result = []
    for left, right in available:
        cursor = left
        for first, last in excluded:
            if last <= cursor or first >= right:
                continue
            if cursor < first:
                result.append((cursor, first))
            cursor = max(cursor, last)
            if cursor >= right:
                break
        if cursor < right:
            result.append((cursor, right))
    return result


def discover(rows, modules):
    """Return admitted (base, pages) regions from independent source inputs.

    ``rows`` contains (base, length, kind, attrs). ``modules`` contains
    (start, end), preserving the original Multiboot endpoint convention.
    Every input record is validated, including disabled/out-of-window rows.
    """
    for base, size, kind, attrs in rows:
        require(0 <= base <= MASK and 0 < size <= MASK and base + size <= MASK)
        require(0 <= kind <= 0xffffffff and 0 <= attrs <= 0xffffffff)
    for first, last in modules:
        require(0 <= first < last <= MASK and last - first <= MASK)
    green, red = [], [(0, WINDOW_LOW), *modules]
    for base, size, kind, attrs in rows:
        if not attrs & 1:
            continue
        (green if kind == 1 and not attrs & 2 else red).append((base, base + size))
    clip = lambda spans: [(max(a, WINDOW_LOW), min(b, WINDOW_HIGH)) for a, b in spans]
    free = _subtract(_union(clip(green)), _union(clip(red)))
    regions = []
    for first, last in free:
        first = (first + PAGE - 1) // PAGE * PAGE
        last = last // PAGE * PAGE
        while first < last:
            count = min(65536, (last - first) // PAGE)
            regions.append((first, count))
            require(len(regions) <= 32, -7)
            first += count * PAGE
    require(bool(regions), -12)
    return regions


def packed_state(regions):
    """Construct every offset, arena header, and initially empty bitmap."""
    arenas = [words(ARENA_MAGIC, count, base, 0, count, 0, 0, 0)
              + bytes((count + 7) // 8) for base, count in regions]
    offsets = [32 + 8 * len(arenas)]
    for arena in arenas:
        offsets.append(offsets[-1] + len(arena))
    return words(LAYOUT_MAGIC, 1, len(arenas), *offsets) + b''.join(arenas)


def _roots(initial_work, initial_metadata):
    work = bytes(WORK_BYTES) if initial_work is None else bytes(initial_work)
    metadata = bytes(METADATA_BYTES) if initial_metadata is None else bytes(initial_metadata)
    return work, metadata


def _refused(status, work, metadata, *, scratch_may_change=False):
    return dict(status=status & MASK, signed_status=status,
                work=None if scratch_may_change else work,
                metadata=metadata, receipt=work[:RECEIPT_BYTES],
                private_scratch_may_change=scratch_may_change,
                publication_allowed=False)


def _empty_roots(work, metadata):
    require(len(work) == WORK_BYTES and len(metadata) == METADATA_BYTES)
    require(not any(work[:RECEIPT_BYTES]) and not any(metadata), -16)


def _success(rows, modules, work, metadata):
    regions = discover(rows, modules)
    state = packed_state(regions)
    count, total = len(regions), sum(pages for _, pages in regions)
    # This bound follows from the whole fixed window, independent of discovery.
    capacity_bound = max(32 + 72 * n + (WINDOW_PAGES + 7 * n) // 8 for n in range(1, 33))
    require(105 <= len(state) <= capacity_bound <= METADATA_BYTES, -5)
    reservations = [(0, WINDOW_LOW), *((first, last - first) for first, last in modules)]
    packet = (words(1, 1, WINDOW_LOW, WINDOW_HIGH, len(rows), len(reservations), 0, 0)
              + b''.join(struct.pack('<QQII', *row) for row in rows)
              + b''.join(words(*span) for span in reservations))
    init_reply = words(0, len(state), count, total)
    count_request, count_reply = words(2, 0, 0, 0), words(0, total, MASK)
    receipt = words(RECEIPT_MAGIC, 1, WINDOW_LOW, WINDOW_HIGH, len(state), count, total,
                    len(rows), len(modules), len(modules) + 1, METADATA_BYTES, 2, 0, 0, 0, 0)
    changed = bytearray(work)
    for at, data in ((REQUEST_AT, packet), (INIT_REPLY_AT, init_reply),
                     (COUNT_REQUEST_AT, count_request), (COUNT_REPLY_AT, count_reply),
                     (STAGE_AT, state), (0, receipt)):
        changed[at:at + len(data)] = data
    for base, pages in regions:
        end = base + pages * PAGE
        assert WINDOW_LOW <= base < end <= WINDOW_HIGH
        assert all(end <= first or last <= base for first, last in modules)
    return dict(status=0, signed_status=0, work=bytes(changed),
                metadata=state + metadata[len(state):], receipt=receipt,
                request=packet, init_reply=init_reply, count_request=count_request,
                count_reply=count_reply, packed_state=state, regions=regions,
                free_pages=total, used_metadata_bytes=len(state), arena_count=count,
                canonical_rows=len(rows), module_count=len(modules),
                reservations=reservations, window=(WINDOW_LOW, WINDOW_HIGH),
                metadata_capacity_bound=capacity_bound,
                private_scratch_may_change=False, publication_allowed=True,
                module_exclusions_absent_from_arenas=True)


def reference(rows, modules=(), *, initial_work=None, initial_metadata=None,
              kernel_start=0x100000, kernel_end=0x334000):
    """Expected publication from independently parsed firmware/module data.

    Refusal dictionaries preserve metadata and receipt. ``work is None`` means
    only private scratch is permitted to change; it is not a wildcard for the
    receipt. No caller is authorized to treat an unvalidated boot receipt as
    physical memory provenance by this function.
    """
    work, metadata = _roots(initial_work, initial_metadata)
    rows, modules = [tuple(row) for row in rows], [tuple(row) for row in modules]
    try:
        _empty_roots(work, metadata)
        require(kernel_start == 0x100000 and kernel_start < kernel_end <= 0x3ff000 and kernel_end % PAGE == 0)
        require(1 <= len(rows) <= 128 and len(modules) <= 64)
        require(all(len(row) == 4 for row in rows) and all(len(row) == 2 for row in modules))
    except Refusal as error:
        return _refused(error.status, work, metadata)
    try:
        return _success(rows, modules, work, metadata)
    except Refusal as error:
        return _refused(error.status, work, metadata, scratch_may_change=True)


def decode_boot(boot):
    """Validate the coordinator's retained boot-work binding, without writes."""
    require(len(boot) == BOOT_BYTES)
    get = lambda at: struct.unpack_from('<Q', boot, at)[0]
    fixed = {0: 0x2badb002, 16: 0x100000, 32: BOOT_MAGIC, 40: 2, 96: 0x100000,
             112: FIXED[0][0], 120: FIXED[0][1], 128: FIXED[1][0], 136: FIXED[1][1],
             144: FIXED[2][0], 152: FIXED[2][1], 10016: 0, 10024: 0x100000,
             11088: 0x2badb002, 11104: 0x100000}
    require(all(get(at) == expected for at, expected in fixed.items()))
    for left, right in ((8, 64), (8, 11096), (24, 104), (24, 11112),
                        (48, 11160), (56, 11144), (72, 11128), (80, 11136), (88, 11120)):
        require(get(left) == get(right))
    count, modules, end, info, address, size, flags = (get(at) for at in (48, 56, 24, 64, 72, 80, 88))
    require(1 <= count <= 128 and modules <= 64)
    require(0x100000 < end <= 0x3ff000 and end % PAGE == 0)
    require(0x1000 <= info <= 0xa0000 - 116 and info % 4 == 0)
    require(0x1000 <= address <= 0xa0000 and 1 <= size <= 3584 and address + size <= 0xa0000)
    require(flags & 64 and not flags & ~0x24f)
    require(get(11168) == 24 * count and get(10008) == modules + 1)
    rows = [struct.unpack_from('<QQII', boot, 3800 + 24 * i) for i in range(count)]
    spans = [struct.unpack_from('<QQ', boot, 10032 + 16 * i) for i in range(modules)]
    return dict(rows=rows, modules=[(base, base + length) for base, length in spans],
                kernel_start=0x100000, kernel_end=end)


def model(boot, initial_work=None, initial_metadata=None):
    """Host root model with source-order shape, one-shot, and boot admission."""
    boot = bytes(boot)
    work, metadata = _roots(initial_work, initial_metadata)
    try:
        require(len(boot) == BOOT_BYTES and len(work) == WORK_BYTES and len(metadata) == METADATA_BYTES)
        _empty_roots(work, metadata)
        inputs = decode_boot(boot)
    except Refusal as error:
        result = _refused(error.status, work, metadata)
    else:
        result = reference(**inputs, initial_work=work, initial_metadata=metadata)
    result['boot'] = boot
    return result


def boot_fixture(rows=None, modules=(), *, kernel_start=0x100000, kernel_end=0x334000,
                 info=0x1000, map_address=0x2000, map_bytes=None, flags=None, fill=0):
    """Author retained boot fields for ordinary host tests, not firmware proof.

    Modules use (start, end). Unused bytes retain ``fill``. Deliberately invalid
    record lengths are allowed so host refusal cases can be authored directly.
    """
    rows = [(0, 0xa0000, 1, 1), (0x100000, 0x3f00000, 1, 1)] if rows is None else list(rows)
    modules = list(modules)
    if map_bytes is None:
        map_bytes = 24 * len(rows)
    if flags is None:
        flags = 64 | (8 if modules else 0)
    data = bytearray([fill] * BOOT_BYTES)
    data[:32] = words(0x2badb002, info, kernel_start, kernel_end)
    data[32:160] = words(BOOT_MAGIC, 2, len(rows), len(modules), info, map_address, map_bytes,
                         flags, kernel_start, kernel_end, *(v for span in FIXED for v in span))
    for index, row in enumerate(rows):
        struct.pack_into('<QQII', data, 3800 + 24 * index, *row)
    struct.pack_into('<3Q', data, 3776, 0, 24 * len(rows), len(rows))
    struct.pack_into('<Q', data, 10008, len(modules) + 1)
    struct.pack_into('<2Q', data, 10016, 0, 0x100000)
    for index, (first, last) in enumerate(modules):
        struct.pack_into('<2Q', data, 10032 + 16 * index, first, last - first)
    values = (0x2badb002, info, kernel_start, kernel_end, flags, map_address, map_bytes,
              len(modules), 0x3000 if modules else 0, len(rows), 24 * len(rows))
    struct.pack_into('<11Q', data, 11088, *values)
    return bytes(data)


class PMMReferenceTests(unittest.TestCase):
    def test_whole_window_and_packed_contract(self):
        expected = reference([(WINDOW_LOW, WINDOW_HIGH - WINDOW_LOW, 1, 1)])
        self.assertEqual(expected['regions'], [(WINDOW_LOW, 13311)])
        self.assertEqual(expected['used_metadata_bytes'], 1768)
        self.assertEqual(expected['free_pages'], 13311)
        self.assertEqual(len(expected['work']), WORK_BYTES)
        self.assertEqual(len(expected['metadata']), METADATA_BYTES)
        self.assertEqual(len(expected['receipt']), RECEIPT_BYTES)
        self.assertEqual(struct.unpack_from('<5Q', expected['packed_state']),
                         (LAYOUT_MAGIC, 1, 1, 40, 1768))
        self.assertEqual(expected['metadata_capacity_bound'], 4027)

    def test_byte_exclusions_and_union_before_rounding(self):
        low = WINDOW_LOW
        merged = reference([(low, 2000, 1, 1), (low + 2000, PAGE - 2000, 1, 1)])
        self.assertEqual(merged['regions'], [(low, 1)])
        gap = reference([(low, 2000, 1, 1), (low + 2001, PAGE - 2001, 1, 1)])
        self.assertEqual(gap['signed_status'], -12)
        excluded = reference([(low, 4 * PAGE, 1, 1)], [(low + PAGE - 1, low + PAGE + 1)])
        self.assertEqual(excluded['regions'], [(low + 2 * PAGE, 2)])
        self.assertTrue(excluded['module_exclusions_absent_from_arenas'])

    def test_unknown_nonvolatile_and_disabled_rows(self):
        low = WINDOW_LOW
        rows = [(low, 8 * PAGE, 1, 1), (low, PAGE, 5, 0),
                (low + PAGE, PAGE, 1, 3), (low + 3 * PAGE, PAGE, 0x1234, 1)]
        expected = reference(rows)
        self.assertEqual(expected['regions'], [(low, 1), (low + 2 * PAGE, 1), (low + 4 * PAGE, 4)])
        late_invalid = reference(rows + [(MASK, 1, 2, 0)])
        self.assertEqual(late_invalid['signed_status'], -22)
        self.assertTrue(late_invalid['private_scratch_may_change'])
        self.assertEqual(late_invalid['metadata'], bytes(METADATA_BYTES))

    def test_fragmentation_capacity_and_complete_tail_preservation(self):
        low = WINDOW_LOW
        rows = [(low, WINDOW_HIGH - low, 1, 1)]
        modules = [(low + (2 * i + 1) * PAGE, low + (2 * i + 2) * PAGE) for i in range(31)]
        initial = bytes(RECEIPT_BYTES) + bytes((i * 29 + 7) & 255 for i in range(WORK_BYTES - RECEIPT_BYTES))
        expected = reference(rows, modules, initial_work=initial)
        self.assertEqual(expected['arena_count'], 32)
        self.assertEqual(expected['used_metadata_bytes'], 4024)
        written = set()
        for at, value in ((0, expected['receipt']), (REQUEST_AT, expected['request']),
                          (INIT_REPLY_AT, expected['init_reply']), (COUNT_REQUEST_AT, expected['count_request']),
                          (COUNT_REPLY_AT, expected['count_reply']), (STAGE_AT, expected['packed_state'])):
            written.update(range(at, at + len(value)))
        self.assertTrue(all(a == b for i, (a, b) in enumerate(zip(initial, expected['work'])) if i not in written))
        modules.append((low + 63 * PAGE, low + 64 * PAGE))
        refused = reference(rows, modules)
        self.assertEqual(refused['signed_status'], -7)
        self.assertEqual(refused['receipt'], bytes(RECEIPT_BYTES))
        self.assertEqual(refused['metadata'], bytes(METADATA_BYTES))

    def test_boot_binding_and_one_shot_precedence(self):
        boot = boot_fixture(modules=[(0x1000000, 0x1000001)], fill=0x75)
        expected = model(boot)
        self.assertEqual(expected['status'], 0)
        self.assertEqual(expected['boot'], boot)
        second = model(boot, expected['work'], expected['metadata'])
        self.assertEqual(second['signed_status'], -16)
        self.assertEqual(second['work'], expected['work'])
        self.assertEqual(second['metadata'], expected['metadata'])
        for at in (0, 32, 40, 48, 56, 96, 104, 112, 120, 128, 136, 144, 152,
                   10008, 10016, 10024, 11088, 11096, 11104, 11112, 11160, 11168):
            changed = bytearray(boot)
            changed[at] ^= 1
            observed = model(changed)
            self.assertEqual(observed['signed_status'], -22, at)
            self.assertEqual(observed['work'], bytes(WORK_BYTES), at)
        metadata = bytearray(METADATA_BYTES)
        metadata[-1] = 1
        self.assertEqual(model(boot, initial_metadata=metadata)['signed_status'], -16)
        self.assertEqual(model(boot[:-1], initial_metadata=metadata)['signed_status'], -22)

    def test_crosscheck_existing_independent_pmm_models(self):
        # These are the existing independent test oracles, not native helpers.
        import test_pmm_multi_init as discovery_oracle
        import test_pmm_multi_arena as allocator_oracle
        rng = random.Random(2026121201)
        for _ in range(96):
            low, extent = WINDOW_LOW, 64 * PAGE
            rows = [(low, extent, 1, 1)]
            rows += [(low + rng.randrange(extent), rng.randrange(1, 3 * PAGE),
                      rng.choice((1, 2, 5)), rng.randrange(4)) for _ in range(rng.randrange(8))]
            modules = [(low + rng.randrange(extent), rng.randrange(1, PAGE)) for _ in range(rng.randrange(8))]
            spans = [(base, base + size) for base, size in modules]
            expected = reference(rows, spans)
            request = discovery_oracle.request(rows, [(0, WINDOW_LOW), *modules], WINDOW_LOW, WINDOW_HIGH)
            status, regions = discovery_oracle.discover(request)
            self.assertEqual(expected['signed_status'], {0: 0, 2: -22, 3: -22, 4: -12, 5: -7}[status])
            if status:
                continue
            self.assertEqual(expected['regions'], regions)
            measured = discovery_oracle.model(request, 32, bytes(expected['used_metadata_bytes']))
            self.assertEqual(measured, (0, expected['init_reply'], expected['packed_state']))
            query = allocator_oracle.model(expected['count_request'], 24, expected['packed_state'])
            self.assertEqual(query, (0, expected['count_reply'], expected['packed_state']))
            for first, last in spans:
                address = first // PAGE * PAGE
                if WINDOW_LOW <= address < WINDOW_HIGH:
                    rejected = allocator_oracle.model(allocator_oracle.request(1, address), 24, expected['packed_state'])
                    self.assertEqual(rejected[0], 7)
                    self.assertEqual(rejected[2], expected['packed_state'])


if __name__ == '__main__':
    unittest.main()
