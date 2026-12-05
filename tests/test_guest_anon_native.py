#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent set/state models and native checks for bounded anonymous maps."""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
import mmap
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys
import tempfile

from test_pmm_multi_arena import compile_hia, text_bytes

ROOT = Path(__file__).resolve().parents[1]
MAP_SOURCE = ROOT / "src/guest_anon_map.hepta"
SHADOW_SOURCE = ROOT / "src/guest_anon_shadow.hepta"
U64 = (1 << 64) - 1
PAGE = 4096
VBASE = 0x40000000
PTE_FLAGS = (1 << 63) | 7
MAGIC = int.from_bytes(b"HKVM0001", "little")
WINDOW = 64 * PAGE


def book(frames=(), generation=1):
    values = list(frames)
    assert len(values) <= 64
    return struct.pack("<68Q", MAGIC, 1, generation, 64,
                       *(values + [0] * (64 - len(values))))


def decode_book(data):
    if len(data) != 544:
        return None
    magic, version, generation, count, *frames = struct.unpack("<68Q", data)
    if (magic, version, count) != (MAGIC, 1, 64) or generation == 0:
        return None
    live = [frame for frame in frames if frame]
    if (any(frame % PAGE or not 0x400000 <= frame < 0xc00000 for frame in live)
            or len(set(live)) != len(live)):
        return None
    return generation, frames


def transition(op, first, count, generation, frames=()):
    frames = tuple(frames)
    return struct.pack("<4Q", op, first, count, generation) + struct.pack("<" + "Q" * len(frames), *frames)


NX = 1 << 63
MAP_PHASES = {0: 7, 1: 6, 2: 1, 3: 1, 5: 8, 6: 9, 7: 9}
PROTECT_PHASES = {0: 5, 1: 3, 2: 4, 3: 4, 5: 10, 6: 11, 7: 11}
MAP_ACCESS = {1: NX | 3, 6: NX | 1, 7: NX, 8: 1, 9: 3}
PROTECT_ACCESS = {3: NX | 1, 4: NX | 3, 5: NX, 10: 1, 11: 3}


def map_model(req, rlen, before):
    def reply(status, value=-5, first=0, count=0, after=before):
        return status, struct.pack("<4Q", status, value & U64, first, count), after

    if rlen != 32:
        return 1, None, before
    if len(req) < 8:
        return reply(2)
    decoded = decode_book(before)
    if decoded is None:
        return reply(4)
    generation, frames = decoded
    op = struct.unpack_from("<Q", req)[0]
    if op not in range(12):
        return reply(3)
    if op == 0:
        if len(req) != 64:
            return reply(2)
        _, nr, address, length, prot, flags, fd, offset = struct.unpack("<8Q", req)
        if nr == 9:
            if length == 0 or offset % PAGE:
                return reply(0, -22)
            if address or offset or prot not in MAP_PHASES or flags != 0x22:
                return reply(0, -95)
            if length > WINDOW:
                return reply(0, -12)
            count = (length + PAGE - 1) // PAGE
            occupied = {index for index, frame in enumerate(frames) if frame}
            first = next((index for index in range(65 - count)
                          if not occupied.intersection(range(index, index + count))), None)
            return reply(0, -12) if first is None else reply(0, VBASE + first * PAGE, first, count)
        if nr == 10:
            if address % PAGE:
                return reply(0, -22)
            if length == 0:
                return reply(0, 0, U64, 0)
            if prot not in MAP_PHASES:
                return reply(0, -95)
            if not VBASE <= address < VBASE + WINDOW:
                return reply(0, -95)
            rounded = (length + PAGE - 1) // PAGE * PAGE
            if rounded > U64 or address + rounded > U64:
                return reply(0, -12)
            first, wanted = (address - VBASE) // PAGE, rounded // PAGE
            available = min(wanted, 64 - first)
            count = next((i for i in range(available) if not frames[first + i]), available)
            result = 0 if count == wanted else -12
            return reply(0, result, first if count else 0, count)
        if nr == 11:
            if address % PAGE or length == 0 or length > (1 << 64) - PAGE:
                return reply(0, -22)
            if not VBASE <= address < VBASE + WINDOW or length > VBASE + WINDOW - address:
                return reply(0, -95)
            first, count = (address - VBASE) // PAGE, (length + PAGE - 1) // PAGE
            if not any(frames[first:first + count]):
                return reply(0, 0, U64, 0)
            return reply(0, 0, first, count)
        return reply(0, -38)
    if len(req) < 32:
        return reply(2)
    _, first, count, expected = struct.unpack_from("<4Q", req)
    if not 0 <= first < 64 or not 1 <= count <= 64 or first + count > 64:
        return reply(6)
    if len(req) != 32 + (8 * count if op in MAP_ACCESS else 0):
        return reply(2)
    if expected != generation:
        return reply(9)
    if generation == U64:
        return reply(10, -75)
    chosen = (list(struct.unpack_from("<" + "Q" * count, req, 32)) if op in MAP_ACCESS
              else frames[first:first + count] if op in PROTECT_ACCESS else [0] * count)
    if op in PROTECT_ACCESS and not all(chosen):
        return reply(7)
    if op in MAP_ACCESS and (any(frames[first:first + count])
                    or any(frame % PAGE or not 0x400000 <= frame < 0xc00000 for frame in chosen)
                    or len(set(chosen)) != len(chosen)
                    or set(chosen).intersection(frame for frame in frames if frame)):
        return reply(7)
    after = frames[:first] + chosen + frames[first + count:]
    return reply(0, generation + 1, first, count, book(after, generation + 1))


def shadow_request(op, first, count, before, after, table=None):
    generation = struct.unpack_from("<Q", before, 16)[0]
    if table is None:
        frames = struct.unpack_from("<64Q", before, 32)
        table = struct.pack("<512Q", *((frame | PTE_FLAGS) if frame else 0 for frame in frames), *([0] * 448))
    elif not isinstance(table, (bytes, bytearray)):
        table = struct.pack("<512Q", *table)
    return struct.pack("<4Q", op, first, count, generation) + before + after + bytes(table)


def shadow_model(req, rlen, before):
    def fail(status):
        return status, struct.pack("<2Q", status, 0), before

    if rlen != 16:
        return 1, None, before
    if len(req) != 5216:
        return fail(2)
    if len(before) != 4096:
        return fail(3)
    old_book, new_book = decode_book(req[32:576]), decode_book(req[576:1120])
    if old_book is None or new_book is None:
        return fail(4)
    op, first, count, expected = struct.unpack_from("<4Q", req)
    old_generation, old = old_book
    new_generation, new = new_book
    if (op not in range(1, 12) or not 0 <= first < 64 or not 1 <= count <= 64
            or first + count > 64 or expected == U64 or old_generation != expected
            or new_generation != expected + 1):
        return fail(5)
    selected = set(range(first, first + count))
    if any(old[index] != new[index] for index in range(64) if index not in selected):
        return fail(5)
    if op in MAP_ACCESS and any(old[index] or not new[index] for index in selected):
        return fail(5)
    if op == 2 and any(new[index] for index in selected):
        return fail(5)
    if op in PROTECT_ACCESS and any(not old[index] or old[index] != new[index] for index in selected):
        return fail(5)
    changed = selected if op in PROTECT_ACCESS else {index for index in selected if old[index] != new[index]}
    if not changed:
        return fail(5)
    table = list(struct.unpack_from("<512Q", req, 1120))
    for index, entry in enumerate(table):
        physical = old[index] if index < 64 else 0
        valid = ((entry & ~(0x63 | NX)) == (physical | 4) and entry & 3 != 2) if physical else entry == 0
        if not valid:
            return fail(6)
    for index in changed:
        if op in PROTECT_ACCESS:
            table[index] = (table[index] & ~(NX | 3)) | PROTECT_ACCESS[op]
        else:
            table[index] = (new[index] | 4 | MAP_ACCESS.get(op, 0)) if new[index] else 0
    return 0, struct.pack("<2Q", 0, len(changed)), struct.pack("<512Q", *table)


def admit(nr=9, address=0, length=PAGE, prot=3, flags=0x22, fd=U64, offset=0):
    return struct.pack("<8Q", 0, nr, address, length, prot, flags, fd, offset)


def word(data, offset, value):
    changed = bytearray(data)
    struct.pack_into("<Q", changed, offset, value)
    return bytes(changed)


def load(path):
    native = C.CDLL(str(Path(path).resolve())).f0
    native.argtypes = [C.c_void_p, C.c_uint64] * 3
    native.restype = C.c_uint32
    return native


def invoke(native, req, before, rlen, expected_reply_size):
    request = C.create_string_buffer(b"\x91" * 32 + req + b"\x91" * 32)
    output = C.create_string_buffer(b"\xa7" * (32 + rlen + 32))
    state = C.create_string_buffer(b"\xb3" * 32 + before + b"\xb3" * 32)
    request_before, output_before, state_before = request.raw, output.raw, state.raw
    status = native(C.addressof(request) + 32, len(req), C.addressof(output) + 32, rlen,
                    C.addressof(state) + 32, len(before))
    assert request.raw == request_before, "request changed"
    assert output.raw[:32] == output_before[:32] and output.raw[32 + rlen:] == output_before[32 + rlen:]
    assert state.raw[:32] == state_before[:32] and state.raw[32 + len(before):] == state_before[32 + len(before):]
    result = output.raw[32:32 + rlen]
    if rlen != expected_reply_size:
        assert result == b"\xa7" * rlen, "invalid reply span changed"
        result = None
    return status, result, state.raw[32:32 + len(before)]


def map_cases():
    empty = book()
    partial = book([0x400000, 0, 0x402000] + [0] * 60 + [0xbff000], 7)
    full = book([0x400000 + i * PAGE for i in range(64)])
    fragmented = book([0x400000 + i * PAGE if i % 2 == 0 else 0 for i in range(64)])
    for state in (empty, partial, full, fragmented, book(generation=U64)):
        for length in (0, 1, PAGE - 1, PAGE, PAGE + 1, WINDOW - 1, WINDOW, WINDOW + 1, U64):
            for prot in MAP_PHASES:
                yield admit(length=length, prot=prot), 32, state
        for address in (0, VBASE - PAGE, VBASE, VBASE + PAGE, VBASE + 63 * PAGE, VBASE + WINDOW, VBASE + 1):
            for length in (0, 1, PAGE, PAGE + 1, WINDOW, U64 - PAGE + 1, U64):
                yield admit(11, address, length), 32, state
                for prot in (*range(9), U64):
                    yield admit(10, address, length, prot), 32, state
    for rlen in (0, 1, 15, 16, 31, 33, 64):
        yield admit(), rlen, empty
    for size in (*range(8), 8, 16, 31, 32, 63, 65, 544):
        yield bytes(size), 32, empty
    for phase in (3, 4, U64):
        yield struct.pack("<Q", phase), 32, empty
    for size in (0, 1, 31, 32, 543, 545):
        yield admit(), 32, bytes(size)
    for at, value in ((0, 0), (8, 0), (8, 2), (16, 0), (24, 63), (24, 65),
                      (32, 1), (32, 0x3ff000), (32, 0xc00000), (32, U64),
                      (536, 0x400001), (536, 0x400000)):
        yield admit(), 32, word(partial, at, value)
    for nr in (0, 1, 10, 12, U64):
        yield admit(nr), 32, empty
    for name, values in (("address", (1, VBASE, U64)), ("prot", (0, 1, 2, 4, 7, U64)),
                         ("flags", (0, 2, 0x21, 0x32, U64)), ("fd", (0, 7, U64)),
                         ("offset", (1, PAGE - 1, PAGE, U64))):
        for value in values:
            yield admit(**{name: value}), 32, empty
    for first, count in ((0, 1), (63, 1), (0, 64), (1, 63), (64, 1), (63, 2), (0, 0), (0, 65), (U64, 1), (0, U64)):
        chosen = [0x500000 + i * PAGE for i in range(min(count, 64))]
        for op in range(1, 12):
            yield transition(op, first, count, 1, chosen if op in MAP_ACCESS else ()), 32, empty
    for req in (transition(1, 0, 1, 1), transition(1, 0, 1, 1, [0x400000, 0x401000]),
                transition(2, 0, 1, 1, [0x400000]), transition(2, 0, 1, 1)[:-1]):
        yield req, 32, empty
    for state in (empty, partial, full):
        generation = decode_book(state)[0]
        for old in (0, generation - 1, generation + 1, U64):
            yield transition(2, 0, 1, old), 32, state
        yield transition(2, 0, 64, generation), 32, state
        for op in PROTECT_ACCESS:
            for first, count in ((0, 1), (0, 3), (2, 1), (63, 1), (0, 64)):
                yield transition(op, first, count, generation), 32, state
                yield transition(op, first, count, generation - 1), 32, state
        yield transition(1, 1, 1, generation, [0xbfe000]), 32, state
    for values in ([0], [1], [0x3ff000], [0xc00000], [U64], [0x400000],
                   [0x501000, 0x501000], [0x501000, 0x500001]):
        yield transition(1, 3, len(values), 7, values), 32, partial
    for op in (1, 2):
        yield transition(op, 0, 1, U64, [0x400000] if op == 1 else ()), 32, book(generation=U64)
    good = [0x400000 + i * PAGE for i in range(64)]
    yield transition(1, 0, 64, 1, good), 32, empty
    yield transition(1, 0, 64, 1, good[:-1] + [0x400001]), 32, empty
    yield transition(1, 0, 64, 1, good[:-1] + [0x400000]), 32, empty


def shadow_cases():
    initial = b"\xa5" * 4096
    old = book([0x400000, 0, 0x402000], 7)
    new = book([0x400000, 0x501000, 0x402000], 8)
    good = shadow_request(1, 1, 1, old, new)
    for bits in (0, 0x20, 0x40, 0x60):
        yield word(word(good, 1120, 0x400000 | PTE_FLAGS | bits), 1136, 0x402000 | PTE_FLAGS | bits), 16, initial
    for index in (0, 1, 2, 63, 64, 511):
        for value in (1, 0x20, 0x40, 0x60, 0x400000 | PTE_FLAGS, U64):
            yield word(good, 1120 + index * 8, value), 16, initial
    for at, values in ((0, (0, 3, U64)), (8, (63, 64, U64)), (16, (0, 64, 65, U64)),
                       (24, (0, 6, 8, U64)), (48, (0, 6, 8, U64)), (592, (0, 7, 9, U64))):
        for value in values:
            yield word(good, at, value), 16, initial
    for base in (32, 576):
        for offset, value in ((0, 0), (8, 2), (24, 63), (32, 0x400001), (536, 0x400000)):
            yield word(good, base + offset, value), 16, initial
    for rlen in (0, 1, 8, 15, 17, 32):
        yield good, rlen, initial
    for size in (0, 1, 31, 32, 575, 1119, 1120, 5215, 5217):
        yield good[:size] if size < len(good) else good + b"x", 16, initial
    for size in (0, 1, 4095, 4097):
        yield good, 16, bytes(size)
    for after in (book([0x400000, 0, 0x402000], 8), book([0x501000, 0x502000, 0x402000], 8),
                  book([0x400000, 0x501000, 0], 8)):
        yield shadow_request(1, 1, 1, old, after), 16, initial
    yield shadow_request(2, 1, 1, old, book([0x400000, 0, 0x402000], 8)), 16, initial
    yield shadow_request(2, 0, 3, old, book(generation=8)), 16, initial
    yield shadow_request(2, 0, 3, old, book([0, 0, 0x402000], 8)), 16, initial
    for first, count in ((0, 64), (63, 1), (1, 63)):
        values = [0] * 64
        for index in range(first, first + count):
            values[index] = 0x400000 + index * PAGE
        yield shadow_request(1, first, count, book(), book(values, 2)), 16, initial

    # Mixed permissions are fed to future map/unmap transitions, not only to
    # isolated protection changes. Preserve A/D and every unselected bit.
    full = book([0x400000 + i * PAGE for i in range(64)], 17)
    next_full = book(decode_book(full)[1], 18)
    for op in PROTECT_ACCESS:
        for first, count in ((0, 1), (63, 1), (0, 64), (1, 62)):
            for permissions in (0, 1, 2, 3):
                table = [(p | (PTE_FLAGS & ~3) | permissions | ((i % 4) << 5))
                         for i, p in enumerate(decode_book(full)[1])] + [0] * 448
                request = shadow_request(op, first, count, full, next_full, table)
                yield request, 16, initial
                for bit in (1, 4, 8, 0x80, 0x100, 1 << 63):
                    yield word(request, 1120 + (first + count - 1) * 8,
                               table[first + count - 1] ^ bit), 16, initial
                yield word(request, 1120 + 511 * 8, 0x20), 16, initial
        yield shadow_request(op, 0, 3, old, book(decode_book(old)[1], 8)), 16, initial
        yield shadow_request(op, 0, 1, old, book([0x401000, 0, 0x402000], 8)), 16, initial
    readonly = [(0x400000 | PTE_FLAGS) & ~2, 0, (0x402000 | PTE_FLAGS) & ~2] + [0] * 509
    yield shadow_request(1, 1, 1, old, new, readonly), 16, initial
    yield shadow_request(2, 0, 3, old, book(generation=8), readonly), 16, initial


    # Initial protection must bind a newly owned frame without transient RW
    # publication. All unrelated entries retain their exact old access bits.
    for op in (6, 7, 8, 9):
        for first, count in ((0, 1), (63, 1), (0, 64), (1, 63)):
            frames = [0] * 64
            for index in range(first, first + count):
                frames[index] = 0x400000 + index * PAGE
            yield shadow_request(op, first, count, book(), book(frames, 2)), 16, initial
        yield shadow_request(op, 1, 1, old, new, readonly), 16, initial
        yield shadow_request(op, 0, 1, old, new, readonly), 16, initial


def run_models(map_native, shadow_native):
    counts = {"map": 0, "shadow": 0}
    statuses = {"map": {}, "shadow": {}}

    def check(kind, req, rlen, before):
        model, fn, size = (map_model, map_native, 32) if kind == "map" else (shadow_model, shadow_native, 16)
        expected = model(req, rlen, before)
        observed = invoke(fn, req, before, rlen, size)
        assert observed == expected, (kind, req[:32].hex(), rlen, expected[0], observed[0])
        counts[kind] += 1
        statuses[kind][expected[0]] = statuses[kind].get(expected[0], 0) + 1
        return expected

    for kind, cases in (("map", map_cases()), ("shadow", shadow_cases())):
        for req, rlen, before in cases:
            check(kind, req, rlen, before)
    histories = 0
    for seed in range(16):
        rng = random.Random(0x6D6D617000 + seed)
        state, table = book(), [0] * 512
        for _ in range(64):
            generation, frames = decode_book(state)
            choice = rng.random()
            if choice < .5:
                req = admit(length=rng.randrange(1, 8 * PAGE + 1), prot=rng.choice(tuple(MAP_PHASES)))
            else:
                first = rng.randrange(64)
                nr = 10 if choice < .8 else 11
                req = admit(nr, VBASE + first * PAGE,
                            rng.randrange(1, min(8, 64 - first) * PAGE + 1),
                            rng.choice(tuple(MAP_PHASES)))
            _, reply, _ = check("map", req, 32, state)
            _, value, first, count = struct.unpack("<4Q", reply)
            if count == 0:
                continue
            nr, prot = struct.unpack_from("<Q", req, 8)[0], struct.unpack_from("<Q", req, 32)[0]
            op = MAP_PHASES[prot] if nr == 9 else PROTECT_PHASES[prot] if nr == 10 else 2
            available = sorted(set(range(0x400000, 0xc00000, PAGE)) - set(frames))
            chosen = rng.sample(available, count) if op in MAP_ACCESS else ()
            before = state
            _, _, state = check("map", transition(op, first, count, generation, chosen), 32, before)
            for index, physical in enumerate(frames):
                if physical:
                    table[index] |= rng.choice((0, 0x20, 0x40, 0x60))
            req = shadow_request(op, first, count, before, state, table)
            _, _, published = check("shadow", req, 16, bytes([rng.randrange(256)]) * 4096)
            table = list(struct.unpack("<512Q", published))
            new_generation, new_frames = decode_book(state)
            assert new_generation == generation + 1
            assert len(set(frame for frame in new_frames if frame)) == sum(bool(frame) for frame in new_frames)
            assert all(((table[i] & ~(0x63 | NX)) == frame | 4 and table[i] & 3 != 2) if frame else table[i] == 0
                       for i, frame in enumerate(new_frames))
            assert table[64:] == [0] * 448
            check("map", transition(2, first, count, generation), 32, state)
            histories += 1
    rng = random.Random(0x616E6F6E)
    valid_map = book([0x400000, 0, 0x402000], 7)
    valid_shadow = shadow_request(1, 1, 1, valid_map, book([0x400000, 0x501000, 0x402000], 8))
    for _ in range(256):
        changed = bytearray(valid_map)
        for _ in range(rng.randrange(1, 4)):
            changed[rng.randrange(len(changed))] ^= 1 << rng.randrange(8)
        check("map", admit(), 32, bytes(changed))
        changed = bytearray(valid_shadow)
        for _ in range(rng.randrange(1, 4)):
            changed[rng.randrange(len(changed))] ^= 1 << rng.randrange(8)
        check("shadow", bytes(changed), 16, b"\xa7" * 4096)
    assert set(statuses["map"]) == {0, 1, 2, 3, 4, 6, 7, 9, 10}
    assert set(statuses["shadow"]) == {0, 1, 2, 3, 4, 5, 6}
    return {"calls": counts, "statuses": statuses, "history_seeds": 16, "published_transitions": histories}


def run_guards(map_native, shadow_native):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    page = mmap.PAGESIZE

    class Guarded:
        def __init__(self, data, readonly=False, start=False):
            self.size = len(data)
            pages = max(1, (self.size + page - 1) // page)
            self.mapping = mmap.mmap(-1, (pages + 2) * page)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            assert libc.mprotect(self.base, page, 0) == 0
            assert libc.mprotect(self.base + (pages + 1) * page, page, 0) == 0
            self.ptr = self.base + page if start else self.base + (pages + 1) * page - self.size
            if self.size:
                C.memmove(self.ptr, data, self.size)
            if readonly:
                assert libc.mprotect(self.base + page, pages * page, mmap.PROT_READ) == 0

        def snapshot(self):
            return C.string_at(self.ptr, self.size) if self.size else b""

        def close(self):
            assert libc.mprotect(self.base, len(self.mapping), mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()

    counts = {"map": 0, "shadow": 0}
    readonly_states = 0
    for kind, fn, model, cases in (("map", map_native, map_model, list(map_cases())),
                                   ("shadow", shadow_native, shadow_model, list(shadow_cases()))):
        for start in (False, True):
            for req, rlen, before in cases:
                status, reply, after = model(req, rlen, before)
                readonly = after == before
                r = Guarded(req, readonly=True, start=start)
                o = Guarded(b"\xa7" * rlen, readonly=reply is None, start=start)
                s = Guarded(before, readonly=readonly, start=start)
                try:
                    actual = fn(r.ptr, r.size, o.ptr, o.size, s.ptr, s.size)
                    assert actual == status and r.snapshot() == req and s.snapshot() == after
                    assert o.snapshot() == (reply if reply is not None else b"\xa7" * rlen)
                    counts[kind] += 1
                    readonly_states += readonly
                finally:
                    r.close(); o.close(); s.close()
    # Later inputs are inaccessible: early length refusals must not read them.
    dead = Guarded(b"")
    try:
        assert map_native(dead.ptr, 64, dead.ptr, 31, dead.ptr, 544) == 1
        assert shadow_native(dead.ptr, 5216, dead.ptr, 15, dead.ptr, 4096) == 1
        for fn, qlen, slen, expected, rlen in (
                (map_native, 7, 544, 2, 32), (map_native, 64, 543, 4, 32),
                (shadow_native, 5215, 4096, 2, 16), (shadow_native, 5216, 4095, 3, 16)):
            output = Guarded(b"\xa7" * rlen)
            try:
                assert fn(dead.ptr, qlen, output.ptr, rlen, dead.ptr, slen) == expected
                words = struct.unpack("<" + "Q" * (rlen // 8), output.snapshot())
                assert words == ((expected, (-5) & U64, 0, 0) if rlen == 32 else (expected, 0))
            finally:
                output.close()
    finally:
        dead.close()
    return {"calls": counts, "readonly_state_calls": readonly_states,
            "inaccessible_preflight_calls": 6, "exact_start_and_end_PROT_NONE": True}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mutant_controls(compiler, directory):
    empty = book()
    old_book = book([0x400000, 0x401000], 7)
    new_book = book([0, 0x401000], 8)
    stale = word(shadow_request(2, 0, 1, old_book, new_book), 1128, 0x402000 | PTE_FLAGS)
    protection = shadow_request(3, 0, 1, old_book, book([0x400000, 0x401000], 8))
    no_access_table = [(p | (PTE_FLAGS & ~3)) if p else 0
                       for p in decode_book(old_book)[1]] + [0] * 448
    restore = shadow_request(3, 0, 1, old_book, book([0x400000, 0x401000], 8), no_access_table)
    none_request = shadow_request(5, 0, 1, old_book, book([0x400000, 0x401000], 8))
    bad_none = word(none_request, 1120, 0x400000 | (PTE_FLAGS & ~3) | 2)
    prefix_book = book([0x400000, 0, 0x402000], 7)
    initial_read = shadow_request(6, 0, 1, book(), book([0x400000], 2))
    initial_none = shadow_request(7, 0, 1, book(), book([0x400000], 2))
    executable = shadow_request(10, 0, 1, old_book, book([0x400000, 0x401000], 8))
    nonexec = shadow_request(3, 0, 1, old_book, book([0x400000, 0x401000], 8),
                            [0x400000 | 7, 0x401000 | PTE_FLAGS] + [0] * 510)
    specs = (
        ("missing-execute-grant", SHADOW_SOURCE,
         b"bit.and(f0__write_accessible__read_only,f0__write_accessible__no_nx)",
         b"bit.or(f0__write_accessible__read_only,f0__write_accessible__read_only)",
         executable, 16, bytes(PAGE), shadow_model),
        ("missing-execute-revoke", SHADOW_SOURCE,
         b"bit.or(f0__write_permission__base,f0__write_permission__nx)",
         b"bit.or(f0__write_permission__base,f0__write_permission__base)",
         nonexec, 16, bytes(PAGE), shadow_model),
        ("initial-read-writable", SHADOW_SOURCE,
         b"select(f0__write_changed__read_only,f0__write_changed__read_flags,f0__write_changed__flags)",
         b"select(f0__write_changed__read_only,f0__write_changed__flags,f0__write_changed__flags)",
         initial_read, 16, bytes(PAGE), shadow_model),
        ("initial-none-accessible", SHADOW_SOURCE,
         b"select(f0__write_changed__inaccessible,f0__write_changed__none_flags,f0__write_changed__accessible)",
         b"select(f0__write_changed__inaccessible,f0__write_changed__accessible,f0__write_changed__accessible)",
         initial_none, 16, bytes(PAGE), shadow_model),
        ("omitted-protection-prefix", MAP_SOURCE,
         b"compare.eq(f0__protect_hole__count,f0__protect_hole__z)",
         b"compare.eq(f0__protect_hole__count,f0__protect_hole__count)",
         admit(10, VBASE, 3 * PAGE, 1), 32, prefix_book, map_model),
        ("missing-none-revoke", SHADOW_SOURCE,
         b"f0__write_permission__i,f0__write_permission__none) write_accessible",
         b"f0__write_permission__i,f0__write_permission__read_write) write_accessible",
         none_request, 16, b"\xa5" * 4096, shadow_model),
        ("missing-none-restore", SHADOW_SOURCE,
         b"bit.or(f0__write_permission__none,f0__write_permission__read)",
         b"bit.and(f0__write_permission__none,f0__write_permission__mask)",
         restore, 16, b"\xa5" * 4096, shadow_model),
        ("invalid-nonpresent-write", SHADOW_SOURCE,
         b"compare.ne(f0__table_live__access,f0__table_live__write_only)",
         b"compare.eq(f0__table_live__access,f0__table_live__access)",
         bad_none, 16, b"\xa5" * 4096, shadow_model),
        ("missing-write-revoke", SHADOW_SOURCE,
         b"bit.and(f0__write_permission__seen,f0__write_permission__mask)",
         b"bit.or(f0__write_permission__seen,f0__write_permission__write_bit)",
         protection, 16, b"\xa5" * 4096, shadow_model),
        ("protect-hole-admission", MAP_SOURCE,
         b"compare.ne(f0__protect_slot__value,f0__protect_slot__z)",
         b"compare.eq(f0__protect_slot__value,f0__protect_slot__value)",
         admit(10, VBASE, PAGE, 1), 32, empty, map_model),
        ("epoch-wrap", MAP_SOURCE,
         b"compare.ne(f0__epoch_bound__expected,f0__epoch_bound__max)",
         b"compare.eq(f0__epoch_bound__expected,f0__epoch_bound__expected)",
         transition(1, 0, 1, U64, [0x400000]), 32, book(generation=U64), map_model),
        ("unsupported-map-flags", MAP_SOURCE,
         b"compare.eq(f0__map_policy__flags,f0__map_policy__allowed)",
         b"compare.eq(f0__map_policy__flags,f0__map_policy__flags)",
         admit(flags=0x21), 32, empty, map_model),
        ("missing-NX", SHADOW_SOURCE,
         b'f0__write_changed__flags:u64 = const() {"value":9223372036854775815}',
         b'f0__write_changed__flags:u64 = const() {"value":7}',
         shadow_request(1, 0, 1, empty, book([0x400000], 2)), 16, b"\xa5" * 4096, shadow_model),
        ("stale-live-PTE", SHADOW_SOURCE,
         b"compare.eq(f0__table_live__cleared,f0__table_live__expected)",
         b"compare.eq(f0__table_live__cleared,f0__table_live__cleared)",
         stale, 16, b"\xa5" * 4096, shadow_model),
    )
    report = {}
    for name, path, old, new, req, rlen, before, model in specs:
        source = path.read_bytes()
        assert source.count(old) == 1
        changed = source.replace(old, new)
        raw = compile_hia(compiler, changed)
        assert raw == compile_hia(compiler, changed)
        obj, library = directory / (name + ".o"), directory / (name + ".so")
        obj.write_bytes(raw)
        assert not subprocess.check_output(["nm", "-u", obj]).strip()
        subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", library, obj], check=True)
        assert text_bytes(obj) == text_bytes(library)
        original = directory / ("map.o" if path == MAP_SOURCE else "shadow.o")
        assert text_bytes(obj) != text_bytes(original)
        expected = model(req, rlen, before)
        actual = invoke(load(library), req, before, rlen, rlen)
        assert actual != expected, (name, "mutant escaped independent model")
        (directory / (name + ".hepta")).write_bytes(changed)
        report[name] = {"status": "DETECTED", "source_sha256": sha(changed),
                        "object_sha256": sha(raw), "text_sha256": sha(text_bytes(obj)),
                        "expected_status": expected[0], "observed_status": actual[0],
                        "expected_state_sha256": sha(expected[2]), "observed_state_sha256": sha(actual[2]),
                        "expected_reply_sha256": sha(expected[1]), "observed_reply_sha256": sha(actual[1])}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--map", type=Path, required=True)
    parser.add_argument("--shadow", type=Path, required=True)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "build/guest-anon-native-report.json")
    parser.add_argument("--guard-worker", action="store_true")
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(run_guards(load(args.map), load(args.shadow)), sort_keys=True))
        return
    if args.compiler is None:
        parser.error("--compiler is required for native byte binding and compiled controls")
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    compiler, map_library, shadow_library = args.compiler.resolve(), args.map.resolve(), args.shadow.resolve()
    inputs = [MAP_SOURCE, SHADOW_SOURCE, Path(__file__).resolve(),
              ROOT / "tests/test_pmm_multi_arena.py", ROOT / "compatibility/hia-toolchain-lock.json",
              compiler, map_library, shadow_library]
    before = {str(path): sha(path.read_bytes()) for path in inputs}
    report = {"schema": "heptakernel.guest-anon-native.v1", "status": "FAIL", "inputs": before,
              "full_linux_acceptance": "HOLD", "bounded_window_pages": 64,
              "physical_ownership_authenticated_by_host_model": False}
    try:
        lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_text())
        assert sha(compiler.read_bytes()) == lock["compiler_sha256"]
        artifacts = Path(tempfile.mkdtemp(prefix="guest-anon-native-", dir=output.parent))
        report["artifacts"] = str(artifacts)
        report["native_objects"] = {}
        for name, source, library in (("map", MAP_SOURCE, map_library), ("shadow", SHADOW_SOURCE, shadow_library)):
            raw = compile_hia(compiler, source.read_bytes())
            assert raw == compile_hia(compiler, source.read_bytes())
            obj = artifacts / (name + ".o")
            obj.write_bytes(raw)
            assert not subprocess.check_output(["nm", "-u", obj]).strip()
            native = text_bytes(obj)
            assert native == text_bytes(library), (name, "library differs from pinned native source")
            report["native_objects"][name] = {"object_sha256": sha(raw), "native_text_sha256": sha(native),
                                               "empty_PATH_identical_compiles": 2}
        report["model"] = run_models(load(map_library), load(shadow_library))
        command = [sys.executable, "-B", str(Path(__file__).resolve()), "--map", str(map_library),
                   "--shadow", str(shadow_library), "--guard-worker"]
        guarded = subprocess.run(command, capture_output=True, text=True, timeout=90)
        assert guarded.returncode == 0, (guarded.returncode, guarded.stdout, guarded.stderr)
        report["guards"] = json.loads(guarded.stdout)
        report["mutants"] = mutant_controls(compiler, artifacts)
        assert {str(path): sha(path.read_bytes()) for path in inputs} == before
        report["compiler_sources_and_libraries_revalidated_at_end"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = str(exc)
        raise
    finally:
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
