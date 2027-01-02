#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte expectations for the eight-frame joint lease native probe.

This module neither reads HIA source nor interprets it. Arena occupancy sets,
first-free allocation order, and the published receipt format determine expected
bytes. No subject compiler, native function, ctypes object, or guest is used.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from collections import Counter
import hashlib
import struct

U64 = (1 << 64) - 1
PAGE = 4096
LOW, HIGH = 0xC01000, 0x4000000
ROOT_BYTES = (12288, 4096, 20480)
RECEIPT_BYTES, BEFORE, AFTER = 256, 12288, 16384
MAGIC = int.from_bytes(b"HKXJS001", "little")
POOL_MAGIC = int.from_bytes(b"HKPMM001", "little")
META_MAGIC = int.from_bytes(b"HKMA0001", "little")
ARENA_MAGIC = 3552580688320940353
EXPORTS = {
    "reserve": "native_disk_init_exec_joint_reserve_v1",
    "abort": "native_disk_init_exec_joint_abort_v1",
    "handoff": "native_disk_init_exec_joint_handoff_v1",
}
ROLES = ("stack", "code", "data0", "data1", "data2", "data3",
         "shadow_user_pd", "shadow_user_pt")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def word(raw, offset=0):
    return struct.unpack_from("<Q", raw, offset)[0]


def changed_word(raw, offset, value):
    result = bytearray(raw)
    struct.pack_into("<Q", result, offset, value)
    return bytes(result)


def flipped(raw, offset):
    result = bytearray(raw)
    result[offset] ^= 1
    return bytes(result)


def neg(number):
    return (-number) & U64


def blank_work():
    return bytes(RECEIPT_BYTES) + b"\xa5" * (ROOT_BYTES[2] - RECEIPT_BYTES)


def authority(work):
    return work[:RECEIPT_BYTES] + work[BEFORE:BEFORE + PAGE] + work[AFTER:AFTER + PAGE]


def regions(work):
    return tuple((start, work[start:start + length])
                 for start, length in ((0, RECEIPT_BYTES), (BEFORE, PAGE), (AFTER, PAGE)))


def metadata_bytes(rows, occupied, tail=0):
    """Serialize occupied page sets; trailing bytes are caller-owned sentinels."""
    require(len(rows) == len(occupied) and 1 <= len(rows) <= 32, "arena inventory")
    require(type(tail) is int and 0 <= tail <= 255, "tail octet")
    bodies = []
    extents = []
    for (base, count), used in zip(rows, occupied, strict=True):
        require(type(base) is int and type(count) is int and count > 0, "arena geometry")
        require(base % PAGE == 0 and LOW <= base < base + count * PAGE <= HIGH,
                "bounded aligned arena")
        require(all(type(page) is int and 0 <= page < count for page in used), "occupied page")
        require(all(base >= end or base + count * PAGE <= start for start, end in extents),
                "disjoint arenas")
        extents.append((base, base + count * PAGE))
        bits = bytearray((count + 7) // 8)
        for page in used:
            bits[page // 8] |= 1 << (page % 8)
        bodies.append(words(ARENA_MAGIC, count, base, 0, count - len(used), 0, 0, 0) + bits)
    offsets = [32 + len(rows) * 8]
    for body in bodies:
        offsets.append(offsets[-1] + len(body))
    encoded = words(META_MAGIC, 1, len(rows), *offsets) + b"".join(bodies)
    require(len(encoded) <= PAGE and sum(count for _, count in rows) <= 13311,
            "metadata capacity")
    return encoded + bytes([tail]) * (PAGE - len(encoded)), len(encoded)


@dataclass(frozen=True)
class Fixture:
    name: str
    rows: tuple
    occupied: tuple
    pool: bytes
    before: bytes
    after: bytes
    choices: tuple
    free: int
    used: int

    def receipt(self, phase=1):
        require(len(self.choices) == 8 and phase in (1, 2), "complete eight-frame receipt")
        result = words(MAGIC, 1, 8, PAGE, self.used, len(self.rows),
                       self.free, self.free - 8, 1, 4, LOW, HIGH, phase, 0, 0, 0,
                       *(physical for _, _, physical in self.choices),
                       *(arena for arena, _, _ in self.choices))
        require(len(result) == RECEIPT_BYTES, "full receipt")
        return result

    def prepared_work(self, phase=1):
        work = bytearray(blank_work())
        work[:RECEIPT_BYTES] = self.receipt(phase)
        work[BEFORE:BEFORE + PAGE] = self.before
        work[AFTER:AFTER + PAGE] = self.after
        return bytes(work)


def fixture(name="occupied-six", rows=((LOW, 24),), occupied=(frozenset(range(6)),), tail=0x6C):
    rows = tuple(tuple(row) for row in rows)
    occupied = tuple(frozenset(group) for group in occupied)
    before, used = metadata_bytes(rows, occupied, tail)
    pristine, original_used = metadata_bytes(rows, tuple(frozenset() for _ in rows))
    require(original_used == used, "allocation must not alter geometry length")
    total = sum(count for _, count in rows)
    free = total - sum(len(group) for group in occupied)
    choices = tuple((arena, page, base + page * PAGE)
                    for arena, ((base, count), taken) in enumerate(zip(rows, occupied, strict=True))
                    for page in range(count) if page not in taken)[:8]
    updated = [set(group) for group in occupied]
    for arena, page, _ in choices:
        updated[arena].add(page)
    after, after_used = metadata_bytes(rows, updated, tail)
    require(after_used == used, "allocation must retain metadata extent")
    pool = bytearray(ROOT_BYTES[0])
    pool[:128] = words(POOL_MAGIC, 1, LOW, HIGH, used, len(rows), total, 1, 0, 1,
                       PAGE, 2, 0, 0, 0, 0)
    pool[128:192] = words(1, 1, LOW, HIGH, 1, 1, 0, 0)
    pool[4320:4352] = words(0, used, len(rows), total)
    pool[4352:4384] = words(2, 0, 0, 0)
    pool[4384:4408] = words(0, total, U64)
    pool[4416:4416 + used] = pristine[:used]
    return Fixture(name, rows, occupied, bytes(pool), before, after, choices, free, used)


def fixtures():
    return (
        fixture("all-free", occupied=(frozenset(),), tail=0),
        fixture(),
        fixture("eight-arenas", tuple((LOW + 0x3000 * i, 1) for i in range(8)),
                tuple(frozenset() for _ in range(8)), tail=0x9A),
        fixture("window-upper-bound", ((HIGH - 8 * PAGE, 8),), (frozenset(),), tail=0x31),
        fixture("fragmented", ((LOW, 3), (LOW + 0xF000, 9)),
                (frozenset({0}), frozenset({0, 2})), tail=0x6C),
        fixture("exact-eight", ((LOW, 8),), (frozenset(),), tail=0x79),
        fixture("thirty-two-arenas", tuple((LOW + 0x2000 * i, 1) for i in range(32)),
                tuple(frozenset({0}) if i % 3 == 0 else frozenset() for i in range(32)),
                tail=0xD3),
    )


@dataclass(frozen=True)
class Case:
    name: str
    group: str
    action: str
    roots: tuple
    expected_status: int
    metadata_after: bytes
    work_regions: tuple
    full_work_unchanged: bool = False
    continues_previous: bool = False


def case(name, group, action, roots, status, metadata=None, work=None, *,
         unchanged=False, continues=False):
    require(action in EXPORTS and len(roots) == 3, "case ABI")
    roots = tuple(bytes(raw) for raw in roots)
    return Case(name, group, action, roots, status,
                roots[1] if metadata is None else bytes(metadata),
                regions(roots[2] if work is None else work),
                unchanged, continues)


def lifecycle(f):
    """Nine ordered calls, with actual prior native roots fed to the next call."""
    empty = blank_work()
    ready, handed = f.prepared_work(), f.prepared_work(2)
    aborted = bytes(RECEIPT_BYTES) + ready[RECEIPT_BYTES:]
    rows = [
        ("reserve", "reserve", f.before, empty, 0, f.after, ready, False),
        ("reserve-busy", "reserve", f.after, ready, neg(16), f.after, ready, True),
        ("abort", "abort", f.after, ready, 0, f.before, aborted, False),
        ("abort-empty", "abort", f.before, aborted, neg(16), f.before, aborted, True),
        ("reserve-reuse", "reserve", f.before, aborted, 0, f.after, ready, False),
        ("handoff", "handoff", f.after, ready, 0, f.after, handed, False),
        ("reserve-owned", "reserve", f.after, handed, neg(16), f.after, handed, True),
        ("abort-owned", "abort", f.after, handed, neg(16), f.after, handed, True),
        ("handoff-owned", "handoff", f.after, handed, neg(16), f.after, handed, True),
    ]
    return [case(f"lifecycle-{f.name}-{name}", "lifecycle", action,
                 (f.pool, before, work), status, metadata, expected,
                 unchanged=unchanged, continues=index > 0)
            for index, (name, action, before, work, status, metadata, expected, unchanged)
            in enumerate(rows)]


def matrix():
    result = [row for f in fixtures() for row in lifecycle(f)]
    f = fixture()
    empty, ready, handed = blank_work(), f.prepared_work(), f.prepared_work(2)

    # Shape validation precedes every payload/stage check.
    for phase, metadata, work in ((0, f.before, empty), (1, f.after, ready), (2, f.after, handed)):
        for action in EXPORTS:
            for index in range(3):
                for delta in (-1, 1):
                    roots = [f.pool, metadata, work]
                    roots[index] = roots[index][:-1] if delta < 0 else roots[index] + b"\x93"
                    result.append(case(f"shape-p{phase}-{action}-r{index}-d{delta:+d}", "shape", action,
                                       roots, neg(22), unchanged=True))

    # Reserve requires every byte of the complete receipt to be empty.
    for offset in range(0, RECEIPT_BYTES, 8):
        work = flipped(empty, offset)
        result.append(case(f"busy-word-{offset:03d}", "busy", "reserve",
                           (f.pool, f.before, work), neg(16), unchanged=True))

    for action in ("abort", "handoff"):
        result.append(case("empty-" + action, "state", action,
                           (f.pool, f.before, empty), neg(16), unchanged=True))
        for phase in (0, 3, U64):
            work = changed_word(ready, 96, phase)
            result.append(case(f"phase-{phase}-{action}", "state", action,
                               (f.pool, f.after, work), neg(16), unchanged=True))
    old = changed_word(ready, 0, int.from_bytes(b"HKXRS001", "little"))
    for action in EXPORTS:
        result.append(case("old-magic-" + action, "old-magic", action,
                           (f.pool, f.after, old), neg(16), unchanged=True))

    # Individual public pool/header/paired-receipt fields; all fail before staging.
    pool_offsets = tuple(range(0, 192, 8)) + tuple(range(4320, 4408, 8)) + tuple(range(4416, 4456, 8))
    for offset in pool_offsets:
        for action in EXPORTS:
            roots = (flipped(f.pool, offset), f.before if action == "reserve" else f.after,
                     empty if action == "reserve" else ready)
            result.append(case(f"pool-{offset:04d}-{action}", "pool", action,
                               roots, neg(22), unchanged=True))

    # All 32 receipt words are independently corrupted for both consuming entries.
    for offset in range(0, RECEIPT_BYTES, 8):
        for action in ("abort", "handoff"):
            work = flipped(ready, offset)
            result.append(case(f"receipt-{offset:03d}-{action}", "receipt", action,
                               (f.pool, f.after, work), neg(16 if offset in (0, 96) else 5),
                               unchanged=offset in (0, 96)))

    for action in ("abort", "handoff"):
        for offset in (0, 64, 104, PAGE - 1):
            result.append(case(f"stale-{offset:04d}-{action}", "stale", action,
                               (f.pool, flipped(f.after, offset), ready), neg(16), unchanged=True))
        for start, label, status, unchanged in ((BEFORE, "before", neg(5), False),
                                                 (AFTER, "after", neg(16), True)):
            for offset in (64, PAGE - 1):
                work = flipped(ready, start + offset)
                result.append(case(f"snapshot-{label}-{offset:04d}-{action}", "snapshot", action,
                                   (f.pool, f.after, work), status, unchanged=unchanged))

    for free in range(8):
        small = fixture(f"capacity-{free}", ((LOW, 8),), (frozenset(range(8 - free)),), tail=0xB7)
        staged = bytearray(empty)
        staged[BEFORE:BEFORE + PAGE] = small.before
        result.append(case(f"capacity-{free}", "capacity", "reserve",
                           (small.pool, small.before, empty), neg(12), work=staged))

    # The current PMM has to retain the authenticated pool geometry. A second
    # valid arena at a different base must not be treated as the original pool.
    wrong = changed_word(f.before, word(f.before, 24) + 16, LOW + 0x100000)
    for label, metadata in (("other-valid-geometry", wrong),
                            ("metadata-magic", flipped(f.before, 0)),
                            ("metadata-offset", flipped(f.before, 24)),
                            ("free-count", flipped(f.before, word(f.before, 24) + 32)),
                            ("bitmap-count-mismatch", flipped(f.before, word(f.before, 24) + 64))):
        staged = bytearray(empty)
        staged[BEFORE:BEFORE + PAGE] = metadata
        result.append(case("metadata-" + label, "metadata", "reserve",
                           (f.pool, metadata, empty), neg(5), work=staged))

    names = [row.name for row in result]
    require(len(names) == len(set(names)), "unique case names")
    return result


def resolve_inputs(row, previous):
    """Continue native state without using its output to invent expectations."""
    if not row.continues_previous:
        return row
    require(previous is not None and len(previous) == 3, "missing lifecycle predecessor")
    require(previous[0] == row.roots[0] and previous[1] == row.roots[1],
            (row.name, "predecessor pool/metadata do not match independent expectations"))
    require(authority(previous[2]) == authority(row.roots[2]),
            (row.name, "predecessor receipt/snapshots do not match independent expectations"))
    return replace(row, roots=tuple(previous))


def compare_bytes(name, observed, expected):
    if observed != expected:
        at = next((i for i, pair in enumerate(zip(observed, expected)) if pair[0] != pair[1]),
                  min(len(observed), len(expected)))
        raise AssertionError((name, "byte mismatch", at, len(observed), len(expected),
                              sha(observed), sha(expected)))


def check(row, status, after):
    require(type(status) is int and status == row.expected_status,
            (row.name, "u64 status", row.expected_status, status))
    require(len(after) == 3 and all(type(raw) is bytes for raw in after), "complete byte roots")
    require(tuple(map(len, after)) == tuple(map(len, row.roots)), (row.name, "root extents"))
    compare_bytes(row.name + ":pool", after[0], row.roots[0])
    compare_bytes(row.name + ":metadata", after[1], row.metadata_after)
    for offset, expected in row.work_regions:
        compare_bytes(row.name + f":work[{offset}]", after[2][offset:offset + len(expected)], expected)
    if row.full_work_unchanged:
        compare_bytes(row.name + ":entire-work", after[2], row.roots[2])
    return dict(status_matches=True, complete_pool_unchanged=True, complete_metadata_matches=True,
                complete_receipt_matches=True, complete_before_after_snapshots_match=True,
                full_work_unchanged_checked=row.full_work_unchanged)


def synthetic_expected(row):
    """Data-only oracle checker tests; never used by the native driver."""
    work = bytearray(row.roots[2])
    for offset, expected in row.work_regions:
        work[offset:offset + len(expected)] = expected
    return row.roots[0], row.metadata_after, bytes(work)


def describe(row):
    return dict(name=row.name, group=row.group, action=row.action, export=EXPORTS[row.action],
                continues_previous=row.continues_previous, expected_status=row.expected_status,
                input_roots=[dict(bytes=len(raw), sha256=sha(raw)) for raw in row.roots],
                metadata_after=dict(bytes=len(row.metadata_after), sha256=sha(row.metadata_after)),
                work_regions=[dict(offset=offset, bytes=len(raw), sha256=sha(raw))
                              for offset, raw in row.work_regions],
                full_work_unchanged=row.full_work_unchanged)


def summary(rows):
    return dict(cases=len(rows), groups=dict(sorted(Counter(row.group for row in rows).items())),
                actions=dict(sorted(Counter(row.action for row in rows).items())),
                expected_successes=sum(row.expected_status == 0 for row in rows),
                expected_refusals=sum(row.expected_status != 0 for row in rows),
                chained_calls=sum(row.continues_previous for row in rows),
                compiler_invocations=0, native_subject_calls=0, guest_executions=0)
