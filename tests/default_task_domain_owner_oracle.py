#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary byte/set model for versioned domain ownership.

This module never reads or interprets HIA, loads an object, calls a provider,
dereferences a recorded frame address, or establishes physical/task authority.
All returns and writes describe the three public allocated-buffer contracts.
"""
from __future__ import annotations

import hashlib
import struct

MASK = (1 << 64) - 1
PAGE = 4096
DOMAIN_BYTES = 16384
OWNER_BYTES = 4640
PAIR_BYTES = 49408
METADATA_BYTES = 4096
WINDOWS = ((0xC01000, 0x2000000), (0x2000000, 0x4000000))
DOMAIN_OFFSETS = (16640, 33024)
DOMAIN_MAGIC = int.from_bytes(b"HKDDOM01", "little")
PAIR_MAGIC = int.from_bytes(b"HKDPAIR1", "little")
LAYOUT_MAGIC = int.from_bytes(b"HKMA0001", "little")
ARENA_MAGIC = 3552580688320940353
BOOK_MAGIC = int.from_bytes(b"HKVM0001", "little")
SIZES = {
    "domain_init": (DOMAIN_BYTES, OWNER_BYTES),
    "domain_check": (DOMAIN_BYTES, OWNER_BYTES),
    "pair_check": (PAIR_BYTES, OWNER_BYTES, OWNER_BYTES),
}
EXPORTS = {
    "domain_init": "native_default_task_domain_owner_init",
    "domain_check": "native_default_task_domain_owner_check",
    "pair_check": "native_default_task_pair_owner_check",
}
ERR_INVALID, ERR_BUSY, ERR_IO = -22, -16, -5
SOURCE_SHA256 = "7121037875a7b47c404ffe57af41a2dbcea64f8a76039646035ca8804cb01415"
ABI_SHA256 = "cdc3fab84cb8bf0ff27f1d9eea3b0fe7fa2b0c9ceec8098651b66f0780680971"


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def put64(data, offset, value):
    assert isinstance(value, int) and 0 <= value <= MASK
    struct.pack_into("<Q", data, offset, value)


def words(*values):
    assert all(isinstance(value, int) and 0 <= value <= MASK for value in values)
    return struct.pack("<" + "Q" * len(values), *values)


def pattern(seed, label, length):
    return hashlib.shake_256(bytes(seed) + label.encode("utf-8")).digest(length)


def changed(data, offset, value):
    result = bytearray(data)
    put64(result, offset, value)
    return bytes(result)


def toggled(data, offset, mask=1):
    result = bytearray(data)
    result[offset] ^= mask
    return bytes(result)


class _Refusal(Exception):
    def __init__(self, code, stage):
        self.code = code
        self.stage = stage


def _require(condition, code, stage):
    if not condition:
        raise _Refusal(code, stage)


def _metadata(data, used, stage):
    """Decode complete bounded metadata using independent integer bit sets."""
    _require(105 <= used <= METADATA_BYTES and len(data) >= METADATA_BYTES,
             ERR_IO, stage)
    _require(u64(data, 0) == LAYOUT_MAGIC and u64(data, 8) == 1,
             ERR_IO, stage)
    count = u64(data, 16)
    _require(1 <= count <= 32, ERR_IO, stage)
    header = 32 + 8 * count
    _require(header <= used, ERR_IO, stage)
    offsets = tuple(u64(data, 24 + 8 * index) for index in range(count + 1))
    _require(offsets[0] == header and offsets[-1] == used, ERR_IO, stage)
    arenas = []
    for first, last in zip(offsets, offsets[1:]):
        _require(header <= first <= last <= used and last - first >= 65,
                 ERR_IO, stage)
        magic, pages, base, reserved, free, zero0, zero1, zero2 = struct.unpack_from("<8Q", data, first)
        _require(magic == ARENA_MAGIC and 1 <= pages <= 13311,
                 ERR_IO, stage)
        _require(WINDOWS[0][0] <= base < WINDOWS[1][1] and base % PAGE == 0,
                 ERR_IO, stage)
        _require(pages <= (WINDOWS[1][1] - base) // PAGE, ERR_IO, stage)
        _require(reserved == 0 and free <= pages and (zero0, zero1, zero2) == (0, 0, 0),
                 ERR_IO, stage)
        bitmap_bytes = (pages + 7) // 8
        _require(last - first == 64 + bitmap_bytes, ERR_IO, stage)
        bits = int.from_bytes(data[first + 64:last], "little")
        _require(bits >> pages == 0 and bits.bit_count() + free == pages,
                 ERR_IO, stage)
        end = base + pages * PAGE
        _require(all(end <= old["base"] or base >= old["end"] for old in arenas),
                 ERR_IO, stage)
        occupied = frozenset(base + PAGE * index for index in range(pages) if bits >> index & 1)
        arenas.append(dict(offset=first, end_offset=last, base=base, end=end,
                           pages=pages, free=free, occupied=occupied))
    return dict(used=used, count=count, header=header, offsets=offsets, arenas=arenas,
                occupied=frozenset().union(*(arena["occupied"] for arena in arenas)))


def _same_geometry(left, right, metadata):
    """Compare serialized geometry, excluding only free counts/bitmaps."""
    if left[:metadata["header"]] != right[:metadata["header"]]:
        return False
    return all(left[a["offset"]:a["offset"] + 32] == right[a["offset"]:a["offset"] + 32]
               and left[a["offset"] + 40:a["offset"] + 64] == right[a["offset"] + 40:a["offset"] + 64]
               for a in metadata["arenas"])


def _count_receipt(domain, offset, free):
    return domain[offset:offset + 32] == words(0, free, MASK, 0)


def _domain(domain):
    """Check the domain contract without rerunning discovery or first-fit."""
    _require(len(domain) == DOMAIN_BYTES, ERR_INVALID, "domain-shape")
    slot = u64(domain, 16)
    fixed = {0: DOMAIN_MAGIC, 8: 1, 88: 6, 96: METADATA_BYTES,
             104: 2, 112: 6, 120: 0}
    _require(slot in (0, 1) and all(u64(domain, offset) == value for offset, value in fixed.items()),
             ERR_INVALID, "domain-identity")
    low, high = WINDOWS[slot]
    _require((u64(domain, 24), u64(domain, 32)) == (low, high)
             and not any(domain[224:256]) and not any(domain[13184:DOMAIN_BYTES]),
             ERR_INVALID, "domain-identity")
    used, count, total, free, maps, reservations = struct.unpack_from("<6Q", domain, 40)
    _require(105 <= used <= (3003, 3388)[slot] and 1 <= count <= 32
             and 6 <= total <= (high - low) // PAGE and free == total - 6
             and 1 <= maps <= 128 and 1 <= reservations <= 65,
             ERR_INVALID, "domain-dimensions")
    request_header = words(1, 1, low, high, maps, reservations, 0, 0)
    reservation_start = 320 + 24 * maps
    used_request_end = reservation_start + 16 * reservations
    _require(domain[256:320] == request_header
             and domain[reservation_start:reservation_start + 16] == words(0, WINDOWS[0][0])
             and not any(domain[used_request_end:4432])
             and domain[4512:4544] == words(2, 0, 0, 0),
             ERR_INVALID, "domain-request")
    measured = struct.unpack_from("<4Q", domain, 4432)
    _require(measured[0] == 0 and u64(domain, 4464) == 0
             and 105 <= measured[1] <= METADATA_BYTES and 1 <= measured[2] <= 32
             and 1 <= measured[3] <= (high - low) // PAGE,
             ERR_IO, "domain-measure")
    _require(measured[1:] == (used, count, total)
             and _count_receipt(domain, 4544, total)
             and _count_receipt(domain, 4576, total - 6),
             ERR_IO, "domain-count-receipts")
    _require(domain[4472:4504] == domain[4432:4464] and u64(domain, 4504) == 0,
             ERR_IO, "domain-pristine")
    pristine = domain[4992:9088]
    pristine_meta = _metadata(pristine, used, "domain-pristine")
    _require(not any(pristine[used:]) and pristine_meta["count"] == count,
             ERR_IO, "domain-pristine")
    _require(all(a["free"] == a["pages"] and low <= a["base"] and a["end"] <= high
                 for a in pristine_meta["arenas"])
             and sum(a["pages"] for a in pristine_meta["arenas"]) == total,
             ERR_IO, "domain-pristine")
    claimed = domain[9088:13184]
    claimed_meta = _metadata(claimed, used, "domain-claimed")
    _require(_same_geometry(pristine, claimed, pristine_meta) and not any(claimed[used:]),
             ERR_IO, "domain-claimed")
    initial_frames, initial_indices = [], []
    for index in range(6):
        packet = struct.unpack_from("<8Q", domain, 4608 + 64 * index)
        operation, alignment, pad0, pad1, status, frame, arena_index, raw = packet
        _require((operation, alignment, pad0, pad1, status, raw) == (0, 1, 0, 0, 0, 0)
                 and arena_index < count and low <= frame < high and frame % PAGE == 0,
                 ERR_IO, "domain-initial-packets")
        arena = claimed_meta["arenas"][arena_index]
        _require(arena["base"] <= frame < arena["end"] and frame in arena["occupied"]
                 and frame not in initial_frames,
                 ERR_IO, "domain-initial-packets")
        initial_frames.append(frame)
        initial_indices.append(arena_index)
    _require(tuple(u64(domain, 128 + 8 * index) for index in range(6)) == tuple(initial_frames)
             and tuple(u64(domain, 176 + 8 * index) for index in range(6)) == tuple(initial_indices),
             ERR_IO, "domain-initial-header")
    # Metadata independently proves bitmap/popcount agreement. Set equality
    # therefore excludes hidden extra bits, not just absent initial owners.
    _require(claimed_meta["occupied"] == frozenset(initial_frames),
             ERR_IO, "domain-initial-exact-set")
    return dict(slot=slot, low=low, high=high, used=used, count=count, total=total,
                maps=maps, reservations=reservations, pristine=pristine,
                pristine_meta=pristine_meta, claimed=claimed,
                initial=tuple(initial_frames), initial_indices=tuple(initial_indices))


def _book(owner):
    _require(u64(owner, 4096) == BOOK_MAGIC and u64(owner, 4104) == 1
             and u64(owner, 4112) != 0 and u64(owner, 4120) == 64,
             ERR_INVALID, "owner-book")
    slots = tuple(u64(owner, 4128 + 8 * index) for index in range(64))
    anonymous = tuple(frame for frame in slots if frame)
    _require(all(WINDOWS[0][0] <= frame < WINDOWS[1][1] and frame % PAGE == 0
                 for frame in anonymous) and len(set(anonymous)) == len(anonymous),
             ERR_INVALID, "owner-book")
    return anonymous


def _current(owner, admitted):
    anonymous = _book(owner)
    current = owner[:METADATA_BYTES]
    metadata = _metadata(current, admitted["used"], "owner-metadata")
    _require(_same_geometry(admitted["pristine"], current, admitted["pristine_meta"]),
             ERR_IO, "owner-geometry")
    _require(not any(current[admitted["used"]:]), ERR_IO, "owner-capacity-tail")
    initial = frozenset(admitted["initial"])
    _require(initial <= metadata["occupied"], ERR_IO, "owner-initial-presence")
    anonymous_set = frozenset(anonymous)
    _require(anonymous_set <= metadata["occupied"], ERR_IO, "owner-anonymous-presence")
    _require(initial.isdisjoint(anonymous_set), ERR_IO, "owner-disjoint")
    _require(metadata["occupied"] == initial | anonymous_set, ERR_IO, "owner-exact-union")
    return dict(slot=admitted["slot"], generation=u64(owner, 4112),
                initial_frames=list(admitted["initial"]), anonymous_frames=list(anonymous),
                arena_occupied_counts=[len(a["occupied"]) for a in metadata["arenas"]],
                modeled_owned_count=len(initial | anonymous_set))


def _pair_prefix(pair):
    fixed = {0: PAIR_MAGIC, 8: 1, 16: PAIR_BYTES, 24: 2, 32: 16384, 40: DOMAIN_BYTES,
             48: WINDOWS[0][0], 56: WINDOWS[0][1], 64: WINDOWS[1][1],
             72: 6, 80: METADATA_BYTES, 88: 2}
    maps, modules = u64(pair, 96), u64(pair, 104)
    _require(all(u64(pair, offset) == value for offset, value in fixed.items())
             and 1 <= maps <= 128 and modules <= 64 and not any(pair[112:256]),
             ERR_INVALID, "pair-prefix")
    _require((u64(pair, 304), u64(pair, 312)) == (maps, modules), ERR_INVALID, "pair-prefix")
    for slot, offset in enumerate(DOMAIN_OFFSETS):
        _require(u64(pair, offset + 16) == slot
                 and u64(pair, offset + 72) == maps
                 and u64(pair, offset + 80) == modules + 1,
                 ERR_INVALID, "pair-prefix")


def predict(entry, bodies, lengths=None):
    """Return full-u64 result, complete roots and JSON-native attribution.

    Every declared view must fit its allocated bytes, including rejected shapes.
    Recorded frame addresses and malformed record values are ordinary integers.
    The function never turns an invalid host allocation into a subject test.
    """
    if entry not in SIZES:
        raise ValueError("unknown domain-owner entry")
    sizes = SIZES[entry]
    before = tuple(bytes(body) for body in bodies)
    declared = sizes if lengths is None else tuple(lengths)
    if (len(before) != len(sizes) or len(declared) != len(sizes)
            or any(not isinstance(length, int) or not 0 <= length <= MASK
                   or len(body) < max(size, length)
                   for body, size, length in zip(before, sizes, declared, strict=True))):
        raise ValueError("every modeled view requires a complete ordinary allocation")
    info = dict(model_only=True, stage="shape", model_import_path=[],
                observed_provider_calls=False, modeled_external_imports=0,
                owner_initialized=False, owner_check_passed=False, pair_check_passed=False,
                owner_published=False, all_roots_read_only=entry != "domain_init",
                physical_addresses_are_data=True, modeled_domains=[])
    if declared != sizes:
        return ERR_INVALID & MASK, before, info
    after = list(before)
    try:
        if entry == "pair_check":
            pair = before[0][:PAIR_BYTES]
            _pair_prefix(pair)
            for slot, offset in enumerate(DOMAIN_OFFSETS):
                domain = pair[offset:offset + DOMAIN_BYTES]
                info["current_domain"] = slot
                admitted = _domain(domain)
                info["modeled_domains"].append(_current(before[slot + 1][:OWNER_BYTES], admitted))
            info.update(stage="pair-checked", pair_check_passed=True)
        else:
            domain = before[0][:DOMAIN_BYTES]
            admitted = _domain(domain)
            info["current_domain"] = admitted["slot"]
            owner = before[1][:OWNER_BYTES]
            if entry == "domain_init":
                _require(not any(owner), ERR_BUSY, "owner-busy")
                result = bytearray(before[1])
                result[:METADATA_BYTES] = admitted["claimed"]
                result[4104:4128] = words(1, 1, 64)
                result[4096:4104] = words(BOOK_MAGIC)
                after[1] = bytes(result)
                info.update(stage="owner-published", owner_published=True, owner_initialized=True,
                            modeled_initial_count=6, modeled_anonymous_count=0)
            else:
                info["modeled_domains"].append(_current(owner, admitted))
                info.update(stage="domain-checked", owner_check_passed=True)
    except _Refusal as refusal:
        info["stage"] = refusal.stage
        return refusal.code & MASK, before, info
    return 0, tuple(after), info
