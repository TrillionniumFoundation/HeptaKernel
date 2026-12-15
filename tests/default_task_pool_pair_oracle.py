#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary byte model for the bounded pair of PMM domains.

No HIA source is parsed or interpreted. No native code, physical address or
allocator frame is executed or dereferenced by this module.
"""
from __future__ import annotations

import hashlib
import struct

MASK = (1 << 64) - 1
PAGE = 4096
PHYSICAL_LIMIT = 1 << 52
ARENA_MAGIC = 3552580688320940353
LAYOUT_MAGIC = int.from_bytes(b"HKMA0001", "little")
BOOT_BYTES = 16384
PAIR_BYTES = 49408
WORK_BYTES = 53504
WINDOWS = ((0xC01000, 0x2000000), (0x2000000, 0x4000000))


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def put64(data, offset, value):
    assert 0 <= value <= MASK
    struct.pack_into("<Q", data, offset, value)


def words(*values):
    assert all(0 <= value <= MASK for value in values)
    return struct.pack("<" + "Q" * len(values), *values)


def pattern(seed, label, length):
    return hashlib.shake_256(bytes(seed) + label.encode("utf-8")).digest(length)


def _merged(intervals):
    result = []
    for low, high in sorted(intervals):
        if low >= high:
            continue
        if result and low <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], high))
        else:
            result.append((low, high))
    return result


def eligible_runs(rows, reservations, low, high):
    """Use page-number sets rather than the provider's endpoint walk."""
    if not (0 <= low < high <= PHYSICAL_LIMIT and low % PAGE == high % PAGE == 0):
        return 3, ()
    if any(length == 0 or base < 0 or base + length > MASK
           for base, length, *_ in (*rows, *reservations)):
        return 3, ()
    usable = []
    blocked = []
    for base, length, kind, attributes in rows:
        if attributes & 1:
            extent = (max(base, low), min(base + length, high))
            (usable if kind == 1 and not attributes & 2 else blocked).append(extent)
    blocked.extend((max(base, low), min(base + length, high))
                   for base, length in reservations)
    pages = set()
    for first, last in _merged(usable):
        pages.update(range((first + PAGE - 1) // PAGE, last // PAGE))
    for first, last in blocked:
        if first < last:
            pages.difference_update(range(first // PAGE, (last + PAGE - 1) // PAGE))
    runs = []
    for page in sorted(pages):
        if runs and page == runs[-1][0] + runs[-1][1] and runs[-1][1] < 65536:
            runs[-1] = (runs[-1][0], runs[-1][1] + 1)
        else:
            runs.append((page, 1))
            if len(runs) > 32:
                return 5, ()
    if not runs:
        return 4, ()
    return 0, tuple((page * PAGE, count) for page, count in runs)


def encode_allocator(runs):
    """Encode initially free arenas; no allocator operation is executed."""
    contents = [words(ARENA_MAGIC, count, base, 0, count, 0, 0, 0)
                + bytes((count + 7) // 8) for base, count in runs]
    cursor = 32 + 8 * len(contents)
    offsets = [cursor]
    for content in contents:
        cursor += len(content)
        offsets.append(cursor)
    return words(LAYOUT_MAGIC, 1, len(contents), *offsets) + b"".join(contents)


def discovery(request, reply_size, state):
    """Model the complete original ordinary discovery protocol."""
    before = bytes(state)
    if reply_size != 32:
        return 1, None, before
    if len(request) < 64:
        return 2, words(2, 0, 0, 0), before
    version, operation, low, high, maps, reserved, pad0, pad1 = struct.unpack_from("<8Q", request)
    if (version != 1 or operation not in (0, 1) or maps > 128 or reserved > 128
            or pad0 or pad1 or len(request) != 64 + 24 * maps + 16 * reserved):
        return 2, words(2, 0, 0, 0), before
    rows = tuple(struct.unpack_from("<QQII", request, 64 + 24 * index)
                 for index in range(maps))
    reservations = tuple(struct.unpack_from("<QQ", request, 64 + 24 * maps + 16 * index)
                         for index in range(reserved))
    status, runs = eligible_runs(rows, reservations, low, high)
    if status:
        return status, words(status, 0, 0, 0), before
    encoded = encode_allocator(runs)
    count, total = len(runs), sum(n for _, n in runs)
    if operation == 0:
        return 0, words(0, len(encoded), count, total), before
    if len(before) != len(encoded):
        return 6, words(6, len(encoded), count, total), before
    return 0, words(0, len(encoded), count, total), encoded


def decode_allocator(data):
    """Return validated arena sets, preserving provider table order."""
    if not 24 <= len(data) <= 264480:
        return None
    magic, version, count = struct.unpack_from("<3Q", data)
    if magic != LAYOUT_MAGIC or version != 1 or not 1 <= count <= 32:
        return None
    header = 32 + 8 * count
    if len(data) < header:
        return None
    offsets = struct.unpack_from("<" + "Q" * (count + 1), data, 24)
    if offsets[0] != header or offsets[-1] != len(data):
        return None
    arenas = []
    for begin, end in zip(offsets, offsets[1:]):
        if not header <= begin <= end <= len(data) or end - begin < 64:
            return None
        tag, pages, base, reserved, free, p0, p1, p2 = struct.unpack_from("<8Q", data, begin)
        if (tag != ARENA_MAGIC or not 1 <= pages <= 65536 or not reserved <= pages
                or not free <= pages - reserved or base % PAGE or base >= PHYSICAL_LIMIT
                or base + pages * PAGE > PHYSICAL_LIMIT or p0 or p1 or p2
                or end - begin != 64 + (pages + 7) // 8):
            return None
        occupied = {index * 8 + bit for index, byte in enumerate(data[begin + 64:end])
                    for bit in range(8) if byte & (1 << bit)}
        if (not set(range(reserved)) <= occupied or any(index >= pages for index in occupied)
                or pages - len(occupied) != free):
            return None
        arenas.append((begin, end, base, pages, reserved, occupied))
    intervals = sorted((base, base + pages * PAGE) for _, _, base, pages, _, _ in arenas)
    if any(first[1] > second[0] for first, second in zip(intervals, intervals[1:])):
        return None
    return tuple(arenas)


def pages_operation(request, reply_size, state):
    """Model ordinary count/allocation/release, never dereferencing addresses."""
    before = bytes(state)
    def refuse(status):
        return status, words(status, 0, MASK), before
    if reply_size != 24:
        return 1, None, before
    if len(request) != 32:
        return refuse(2)
    operation, argument, pad0, pad1 = struct.unpack("<4Q", request)
    if operation not in (0, 1, 2):
        return refuse(3)
    if pad0 or pad1:
        return refuse(6)
    if operation == 0 and not (1 <= argument <= 1 << 40 and argument & (argument - 1) == 0):
        return refuse(6)
    if operation == 1 and (argument >= PHYSICAL_LIMIT or argument % PAGE):
        return refuse(7)
    if operation == 2 and argument:
        return refuse(6)
    arenas = decode_allocator(before)
    if arenas is None:
        return refuse(4)
    if operation == 2:
        return 0, words(0, sum(count - len(used) for _, _, _, count, _, used in arenas), MASK), before
    for ordinal, (begin, end, base, count, reserved, used) in enumerate(arenas):
        if operation == 0:
            available = set(range(count)) - used
            candidates = [index for index in available if (base // PAGE + index) % argument == 0]
            if not candidates:
                continue
            index = min(candidates)
            updated = used | {index}
        else:
            if not base <= argument < base + count * PAGE:
                continue
            index = (argument - base) // PAGE
            if index < reserved or index not in used:
                return refuse(7)
            updated = used - {index}
        after = bytearray(before)
        put64(after, begin + 32, count - len(updated))
        for offset in range(begin + 64, end):
            after[offset] = 0
        for position in updated:
            after[begin + 64 + position // 8] |= 1 << (position % 8)
        return 0, words(0, base + index * PAGE, ordinal), bytes(after)
    return refuse(5 if operation == 0 else 7)

# Fixed admitted-boot byte contract from the current arena PMM owner, not the
# historical raw disk_init_pmm.hepta variant with the older image endpoint.
BOOT_MAGIC = 3616443484724871752
FIXED_BOOT_SPANS = ((0x5DF000, 0x5EA000), (0x5EF000, 0x5F1000), (0x7FF000, 0xC01000))
BOOT_FIXED_WORDS = {
    0: 0x2BADB002, 16: 0x100000, 32: BOOT_MAGIC, 40: 2, 96: 0x100000,
    112: 0x5DF000, 120: 0x5EA000, 128: 0x5EF000, 136: 0x5F1000,
    144: 0x7FF000, 152: 0xC01000, 10016: 0, 10024: 0x100000,
    11088: 0x2BADB002, 11104: 0x100000,
}
BOOT_EQUAL_WORDS = ((8, 64), (8, 11096), (24, 104), (24, 11112),
                    (48, 11160), (56, 11144), (72, 11128),
                    (80, 11136), (88, 11120))


def admitted_boot(boot):
    """Decode consistent ordinary records; this never authenticates firmware."""
    if len(boot) != BOOT_BYTES:
        return None
    if any(u64(boot, at) != value for at, value in BOOT_FIXED_WORDS.items()):
        return None
    if any(u64(boot, left) != u64(boot, right) for left, right in BOOT_EQUAL_WORDS):
        return None
    count = u64(boot, 48)
    modules = u64(boot, 56)
    image_end = u64(boot, 24)
    info, address, size, flags = (u64(boot, at) for at in (64, 72, 80, 88))
    if not (1 <= count <= 128 and modules <= 64):
        return None
    if not (0x100000 < image_end <= 0x5DF000 and image_end % PAGE == 0):
        return None
    if not (0x1000 <= info <= 0xA0000 - 116 and info % 4 == 0):
        return None
    if not (0x1000 <= address <= 0xA0000 and 1 <= size <= 3584
            and address + size <= 0xA0000):
        return None
    if not flags & 64 or flags & ~0x24F:
        return None
    if u64(boot, 11168) != count * 24 or u64(boot, 10008) != modules + 1:
        return None
    rows = tuple(struct.unpack_from("<QQII", boot, 3800 + 24 * index)
                 for index in range(count))
    reservations = tuple(struct.unpack_from("<QQ", boot, 10032 + 16 * index)
                         for index in range(modules))
    return dict(rows=rows, reservations=reservations, canonical_count=count,
                module_count=modules)


def boot_fixture(rows=None, reservations=(), *, image_end=0x334000,
                 info=0x1000, map_address=0x2000, map_bytes=None, flags=None,
                 initial=None):
    """Author synthetic allocated-buffer records; no firmware admission credit."""
    if rows is None:
        rows = ((0, 0xA0000, 1, 1), (0x100000, 0x3F00000, 1, 1))
    rows, reservations = tuple(rows), tuple(reservations)
    assert len(rows) <= 128 and len(reservations) <= 64
    if map_bytes is None:
        map_bytes = 24 * len(rows)
    if flags is None:
        flags = 64 | (8 if reservations else 0)
    result = bytearray(BOOT_BYTES if initial is None else initial)
    assert len(result) == BOOT_BYTES
    for at, value in BOOT_FIXED_WORDS.items():
        put64(result, at, value)
    values = {8: info, 24: image_end, 48: len(rows), 56: len(reservations),
              64: info, 72: map_address, 80: map_bytes, 88: flags, 104: image_end,
              10008: len(reservations) + 1,
              11096: info, 11112: image_end, 11120: flags,
              11128: map_address, 11136: map_bytes, 11144: len(reservations),
              11152: 0x3000 if reservations else 0,
              11160: len(rows), 11168: 24 * len(rows)}
    for at, value in values.items():
        put64(result, at, value)
    for index, row in enumerate(rows):
        struct.pack_into("<QQII", result, 3800 + 24 * index, *row)
    for index, reservation in enumerate(reservations):
        struct.pack_into("<QQ", result, 10032 + 16 * index, *reservation)
    return bytes(result)

# The versioned public record is independent of the original provider layout.
PAIR_MAGIC = int.from_bytes(b"HKDPAIR1", "little")
DOMAIN_MAGIC = int.from_bytes(b"HKDDOM01", "little")
DOMAIN_BYTES = 16384
DOMAIN_OFFSETS = (16640, 33024)
SIZES = {"init": (BOOT_BYTES, WORK_BYTES, PAIR_BYTES),
         "validate": (BOOT_BYTES, PAIR_BYTES, WORK_BYTES)}
PAIR_INDEX = {"init": 2, "validate": 1}
WORK_INDEX = {"init": 1, "validate": 2}
ERR_INVALID, ERR_BUSY, ERR_STALE = -22, -16, -11
ERR_IO, ERR_MEMORY, ERR_ARENAS = -5, -12, -7


def changed(data, offset, value):
    result = bytearray(data)
    put64(result, offset, value & MASK)
    return bytes(result)


def toggled(data, offset, mask=1):
    assert 0 <= offset < len(data) and 0 <= mask <= 255
    result = bytearray(data)
    result[offset] ^= mask
    return bytes(result)


def _provider_error(raw, discovery_provider):
    if raw == 0:
        return 0
    if discovery_provider:
        return {2: ERR_INVALID, 3: ERR_INVALID, 4: ERR_MEMORY,
                5: ERR_ARENAS}.get(raw, ERR_IO)
    return ERR_MEMORY if raw == 5 else ERR_IO


def _trace(trace, kind, slot, request, reply, raw, before, after):
    # This is an independent model trace, not an observed native import counter.
    trace.append(dict(provider=kind, domain=slot, operation=u64(request, 8 if kind == "discover" else 0),
                      request_hex=bytes(request).hex(),
                      reply_hex=None if reply is None else bytes(reply).hex(),
                      return_u32=raw, state_bytes=len(before),
                      state_before_sha256=hashlib.sha256(before).hexdigest(),
                      state_after_sha256=hashlib.sha256(after).hexdigest()))


def _invoke_discovery(domain, state_size, reply_at, raw_at, slot, trace):
    count, reservations = u64(domain, 72), u64(domain, 80)
    request = bytes(domain[256:256 + 64 + 24 * count + 16 * reservations])
    before = bytes(domain[4992:4992 + state_size])
    raw, reply, after = discovery(request, 32, before)
    _trace(trace, "discover", slot, request, reply, raw, before, after)
    if reply is not None:
        domain[reply_at:reply_at + 32] = reply
    domain[4992:4992 + state_size] = after
    put64(domain, raw_at, raw)
    return raw


def _invoke_pages(domain, used, request_at, reply_at, raw_at, slot, trace):
    request = bytes(domain[request_at:request_at + 32])
    before = bytes(domain[9088:9088 + used])
    raw, reply, after = pages_operation(request, 24, before)
    _trace(trace, "pages", slot, request, reply, raw, before, after)
    if reply is not None:
        domain[reply_at:reply_at + 24] = reply
    domain[9088:9088 + used] = after
    put64(domain, raw_at, raw)
    return raw


def _prepare_work(boot, decoded):
    work = bytearray(WORK_BYTES)
    work[256:256 + BOOT_BYTES] = boot
    for offset, value in ((8, 1), (16, PAIR_BYTES), (24, 2), (32, BOOT_BYTES),
                          (40, DOMAIN_BYTES), (48, WINDOWS[0][0]), (56, WINDOWS[0][1]),
                          (64, WINDOWS[1][1]), (72, 6), (80, PAGE), (88, 2),
                          (96, decoded["canonical_count"]), (104, decoded["module_count"])):
        put64(work, offset, value)
    maps, modules = decoded["canonical_count"], decoded["module_count"]
    for slot, ((low, high), base) in enumerate(zip(WINDOWS, DOMAIN_OFFSETS, strict=True)):
        domain = memoryview(work)[base:base + DOMAIN_BYTES]
        for offset, value in ((8, 1), (16, slot), (24, low), (32, high),
                              (72, maps), (80, modules + 1), (88, 6), (96, PAGE), (104, 2)):
            put64(domain, offset, value)
        request = (words(1, 1, low, high, maps, modules + 1, 0, 0)
                   + bytes(boot[3800:3800 + 24 * maps])
                   + words(0, WINDOWS[0][0])
                   + bytes(boot[10032:10032 + 16 * modules]))
        domain[256:256 + len(request)] = request
        domain[4512:4544] = words(2, 0, 0, 0)
        for ordinal in range(6):
            domain[4608 + ordinal * 64:4640 + ordinal * 64] = words(0, 1, 0, 0)
    return work


def _metadata(data, used):
    """Independent set/interval validation of the caller's bounded metadata."""
    if not 105 <= used <= PAGE or any(data[used:]):
        return None
    arenas = decode_allocator(bytes(data[:used]))
    if arenas is None:
        return None
    if any(reserved != 0 or count > 13311 or base < WINDOWS[0][0]
           or base + count * PAGE > WINDOWS[1][1]
           for _, _, base, count, reserved, _ in arenas):
        return None
    return arenas


def _transition(before, after, record, used):
    arenas = _metadata(before, used)
    if arenas is None or u64(record, 32) or u64(record, 56):
        return False
    address, ordinal = u64(record, 40), u64(record, 48)
    if ordinal >= len(arenas):
        return False
    begin, _, base, count, _, occupied = arenas[ordinal]
    if address % PAGE or not base <= address < base + count * PAGE:
        return False
    index = (address - base) // PAGE
    if index in occupied or len(occupied) == count:
        return False
    expected = bytearray(before)
    expected[begin + 64 + index // 8] |= 1 << (index % 8)
    put64(expected, begin + 32, count - len(occupied) - 1)
    return bytes(after) == bytes(expected)


def _run_domain(work, decoded, slot, trace):
    base = DOMAIN_OFFSETS[slot]
    domain = memoryview(work)[base:base + DOMAIN_BYTES]
    low, high = WINDOWS[slot]
    put64(domain, 112, 1)
    put64(domain, 264, 0)
    raw = _invoke_discovery(domain, PAGE, 4432, 4464, slot, trace)
    put64(domain, 120, raw)
    if raw:
        return _provider_error(raw, True)
    reply_code, used, arenas_count, free = struct.unpack_from("<4Q", domain, 4432)
    if (reply_code or not 105 <= used <= PAGE or not 1 <= arenas_count <= 32
            or not 1 <= free <= (high - low) // PAGE):
        return ERR_IO
    if free < 6:
        return ERR_MEMORY

    put64(domain, 112, 2)
    put64(domain, 264, 1)
    domain[4472:4504] = domain[4432:4464]
    raw = _invoke_discovery(domain, used, 4472, 4504, slot, trace)
    put64(domain, 120, raw)
    if raw:
        return _provider_error(raw, True)
    pristine = bytes(domain[4992:9088])
    arenas = _metadata(pristine, used)
    if (domain[4472:4504] != domain[4432:4464] or arenas is None
            or len(arenas) != arenas_count
            or sum(count for _, _, _, count, _, _ in arenas) != free
            or any(occupied or not low <= address < address + count * PAGE <= high
                   for _, _, address, count, _, occupied in arenas)):
        return ERR_IO
    domain[9088:13184] = pristine

    put64(domain, 112, 3)
    raw = _invoke_pages(domain, used, 4512, 4544, 4568, slot, trace)
    put64(domain, 120, raw)
    if raw:
        return _provider_error(raw, False)
    if bytes(domain[4544:4568]) != words(0, free, MASK):
        return ERR_IO

    put64(domain, 112, 4)
    claim_status = 0
    for ordinal in range(6):
        at = 4608 + 64 * ordinal
        before = bytes(domain[9088:13184])
        work[PAIR_BYTES:WORK_BYTES] = before
        raw = _invoke_pages(domain, used, at, at + 32, at + 56, slot, trace)
        if raw:
            claim_status = _provider_error(raw, False)
        elif not _transition(before, bytes(domain[9088:13184]),
                             bytes(domain[at:at + 64]), used):
            claim_status = ERR_IO
        if claim_status:
            break
    put64(domain, 120, claim_status & MASK)
    if claim_status:
        return claim_status

    put64(domain, 112, 5)
    raw = _invoke_pages(domain, used, 4512, 4576, 4600, slot, trace)
    put64(domain, 120, raw)
    if raw:
        return _provider_error(raw, False)
    current = bytes(domain[9088:13184])
    after_arenas = _metadata(current, used)
    if (bytes(domain[4576:4600]) != words(0, free - 6, MASK)
            or after_arenas is None or len(after_arenas) != len(arenas)
            or any(before[:5] != after[:5] for before, after in zip(arenas, after_arenas))):
        return ERR_IO
    # Retain every layout/header byte; only each arena's free field and bits vary.
    table_bytes = 32 + 8 * arenas_count
    if current[:table_bytes] != pristine[:table_bytes]:
        return ERR_IO
    for begin, _, _, _, _, _ in arenas:
        if (current[begin:begin + 32] != pristine[begin:begin + 32]
                or current[begin + 40:begin + 64] != pristine[begin + 40:begin + 64]):
            return ERR_IO
    claimed = []
    for ordinal in range(6):
        at = 4608 + ordinal * 64
        address, arena_index = u64(domain, at + 40), u64(domain, at + 48)
        if (bytes(domain[at:at + 32]) != words(0, 1, 0, 0)
                or u64(domain, at + 32) or u64(domain, at + 56)
                or arena_index >= arenas_count or address % PAGE
                or not low <= address < high or address in claimed):
            return ERR_IO
        _, _, arena_base, count, _, occupied = after_arenas[arena_index]
        if not arena_base <= address < arena_base + count * PAGE:
            return ERR_IO
        if (address - arena_base) // PAGE not in occupied:
            return ERR_IO
        claimed.append(address)

    for offset, value in ((40, used), (48, arenas_count), (56, free),
                          (64, free - 6), (112, 6), (120, 0)):
        put64(domain, offset, value)
    for ordinal, address in enumerate(claimed):
        put64(domain, 128 + ordinal * 8, address)
        put64(domain, 176 + ordinal * 8, u64(domain, 4656 + ordinal * 64))
    put64(domain, 0, DOMAIN_MAGIC)
    return 0


def _union(work):
    frames = []
    for slot, (base, (low, high)) in enumerate(zip(DOMAIN_OFFSETS, WINDOWS, strict=True)):
        domain = memoryview(work)[base:base + DOMAIN_BYTES]
        fields = {0: DOMAIN_MAGIC, 8: 1, 16: slot, 24: low, 32: high,
                  88: 6, 96: PAGE, 104: 2, 112: 6, 120: 0}
        if any(u64(domain, at) != value for at, value in fields.items()):
            return False
        claimed = tuple(u64(domain, 128 + 8 * ordinal) for ordinal in range(6))
        if any(address % PAGE or not low <= address < high for address in claimed):
            return False
        frames.append(set(claimed))
    return not (frames[0] & frames[1])


def build_candidate(boot):
    """Pure modeled construction; caller must first apply admitted_boot."""
    decoded = admitted_boot(boot)
    if decoded is None:
        raise ValueError("build_candidate requires an admitted numeric boot record")
    work = _prepare_work(boot, decoded)
    trace = []
    for slot in range(2):
        status = _run_domain(work, decoded, slot, trace)
        if status:
            return status, bytes(work), trace
    if not _union(work):
        return ERR_IO, bytes(work), trace
    put64(work, 0, PAIR_MAGIC)
    return 0, bytes(work), trace


def predict(entry, bodies, lengths=None):
    """Return u64 status, every complete root after, and model-only attribution.

    Buffers may include owned tails beyond the public nominal view. All declared
    views must fit their real supplied allocations. Unsupported host arguments
    raise ValueError rather than inventing a native refusal result.
    """
    if entry not in SIZES:
        raise ValueError("unknown pool-pair entry")
    sizes = SIZES[entry]
    before = tuple(bytes(body) for body in bodies)
    declared = sizes if lengths is None else tuple(lengths)
    if (len(before) != 3 or len(declared) != 3
            or any(not isinstance(length, int) or length < 0
                   or len(body) < max(size, length)
                   for body, size, length in zip(before, sizes, declared))):
        raise ValueError("all modeled views require complete owned allocations")
    info = dict(model_only=True, native_import_count_observed=False,
                stage="shape", private_work_recomputed=False, public_pair_published=False,
                provider_trace=[], model_import_path=[], modeled_provider_calls=0,
                modeled_discovery_calls=0, modeled_pages_calls=0)
    def unchanged(code, stage):
        info["stage"] = stage
        return code & MASK, before, info
    if declared != sizes:
        return unchanged(ERR_INVALID, "shape")
    boot = before[0][:BOOT_BYTES]
    if admitted_boot(boot) is None:
        return unchanged(ERR_INVALID, "boot")
    pair_index, work_index = PAIR_INDEX[entry], WORK_INDEX[entry]
    public = before[pair_index][:PAIR_BYTES]
    if entry == "init":
        if any(public):
            return unchanged(ERR_BUSY, "public-busy")
    else:
        if public[:32] != words(PAIR_MAGIC, 1, PAIR_BYTES, 2):
            return unchanged(ERR_IO, "pair-header")
        if public[256:256 + BOOT_BYTES] != boot:
            return unchanged(ERR_STALE, "boot-freshness")
    status, candidate, trace = build_candidate(boot)
    after = list(before)
    after[work_index] = candidate + before[work_index][WORK_BYTES:]
    info.update(stage="recomputed", private_work_recomputed=True, provider_trace=trace,
                model_import_path=[f"{row['provider']}:{row['domain']}:{row['operation']}" for row in trace],
                modeled_provider_calls=len(trace),
                modeled_discovery_calls=sum(row["provider"] == "discover" for row in trace),
                modeled_pages_calls=sum(row["provider"] == "pages" for row in trace),
                private_pair_ready=u64(candidate, 0) == PAIR_MAGIC,
                private_domain_stages=tuple(u64(candidate, base + 112) for base in DOMAIN_OFFSETS),
                private_domain_results=tuple(u64(candidate, base + 120) for base in DOMAIN_OFFSETS))
    if status:
        info["stage"] = "private-build-refusal"
        return status & MASK, tuple(after), info
    if entry == "validate":
        if candidate[:PAIR_BYTES] != public:
            info["stage"] = "complete-pair-mismatch"
            return ERR_IO & MASK, tuple(after), info
        info["stage"] = "validated"
    else:
        # The final bytes model the prescribed body-before-magic publication.
        # This model and a post-call byte comparison do not observe CPU store order.
        published = bytearray(before[pair_index])
        published[8:PAIR_BYTES] = candidate[8:PAIR_BYTES]
        published[:8] = candidate[:8]
        after[pair_index] = bytes(published)
        info.update(stage="published", public_pair_published=True)
    return 0, tuple(after), info
