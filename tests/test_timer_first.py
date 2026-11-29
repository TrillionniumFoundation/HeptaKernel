#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Differential native timer snapshot selection on x86-64."""
import ctypes
import mmap
import random
import struct
import sys
from pathlib import Path

PAIR = struct.Struct("<QQ")
RESULT = struct.Struct("<QQQQ")
LIMIT = (1 << 63) - 1
POISON = b"\xD9"


def pack(now, timers, declared=None):
    return PAIR.pack(now, len(timers) if declared is None else declared) + b"".join(
        PAIR.pack(*row) for row in timers
    )


def oracle(payload, capacity):
    if capacity < RESULT.size:
        return 1, b""
    bad = (2, RESULT.pack(2, 0, 0, 0))
    if len(payload) < PAIR.size:
        return bad
    now, n = PAIR.unpack_from(payload)
    if not (0 <= now <= LIMIT and 0 <= n <= 128):
        return bad
    timers = memoryview(payload)[PAIR.size:]
    if timers.nbytes != n * PAIR.size:
        return bad
    rows = list(PAIR.iter_unpack(timers))
    if any(when > LIMIT or token == 0 for when, token in rows):
        return bad
    if not rows:
        return 3, RESULT.pack(3, 0, 0, 0)
    # Python sort is stable. Model independently ranks the whole snapshot.
    when, token = sorted(rows, key=lambda row: row[0])[0]
    return 0, RESULT.pack(0, token, when, max(0, when - now))


def check(fn, payload, cap):
    inp = POISON * 3 + payload + POISON * 8
    source = ctypes.create_string_buffer(inp, len(inp))
    reply = ctypes.create_string_buffer(POISON * (cap + 14), cap + 14)
    scratch = ctypes.create_string_buffer(POISON * 5, 5)
    exp, data = oracle(payload, cap)
    got = fn(ctypes.addressof(source) + 3, len(payload),
             ctypes.addressof(reply) + 5, cap, ctypes.addressof(scratch), 5)
    assert got == exp and reply.raw == POISON * 5 + data + POISON * (
        cap + 9 - len(data)
    ), (got, exp, reply.raw.hex(), data.hex(), payload.hex())
    assert source.raw == inp
    assert scratch.raw == POISON * 5


def guard_edges(fn):
    protect = ctypes.CDLL(None, use_errno=True).mprotect
    protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    protect.restype = ctypes.c_int
    page = mmap.PAGESIZE
    with mmap.mmap(-1, 4 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mem:
        addr = ctypes.addressof(ctypes.c_char.from_buffer(mem))
        payload = pack(200, [(201, i + 1) for i in range(128)])
        wire, out = addr + page - len(payload), addr + 3 * page - RESULT.size
        ctypes.memmove(wire, payload, len(payload))
        assert protect(addr, page, mmap.PROT_READ) == 0
        assert protect(addr + page, page, 0) == 0
        assert protect(addr + 3 * page, page, 0) == 0
        assert fn(wire, len(payload), out, RESULT.size, addr + page, 0) == 0
        assert ctypes.string_at(out, RESULT.size) == RESULT.pack(0, 1, 201, 1)
        assert fn(addr + page, 0, addr + 3 * page, 0, addr + page, 0) == 1
        assert fn(addr + page, 0, out, RESULT.size, addr + page, 0) == 2
        assert ctypes.string_at(out, RESULT.size) == RESULT.pack(2, 0, 0, 0)
    return 3


def exercise(fn):
    count = 0
    for now in [0, 1, 9, 10, 11, LIMIT - 1, LIMIT, LIMIT + 1, (1 << 64) - 1]:
        for rows in [[], [(0, 1)], [(LIMIT, 2)], [(10, 9), (10, 1)],
                     [(7, 8), (3, 5), (0, 7)], [(0, 5), (2, 0)],
                     [(0, 3), (LIMIT + 1, 4)], [(10, i + 1) for i in range(128)],
                     [(0, i + 1) for i in range(129)]]:
            for cap in [0, 31, 32, 49]:
                check(fn, pack(now, rows), cap)
                count += 1
    good = pack(1, [(3, 4), (4, 2), (3, 1)])
    for n in range(75):
        check(fn, (good + bytes(75))[:n], RESULT.size)
        count += 1
    for declared in [0, 2, 3, 4, 127, 128, 129, 1 << 63, (1 << 64) - 1]:
        check(fn, pack(4, [(8, 1)] * 3, declared), RESULT.size)
        count += 1
    rnd = random.Random(0xD269)
    for i in range(4500):
        n = rnd.randrange(129) if i % 7 == 0 else rnd.randrange(25)
        rows = [(rnd.randrange(35) if i % 3 else rnd.randrange(LIMIT + 1),
                 rnd.randrange(1, 1 << 64)) for _ in range(n)]
        if n and i % 11 == 0:
            rows[-1] = (LIMIT + 1, 1)
        if n and i % 13 == 0:
            rows[-1] = (42, 0)
        now = rnd.randrange(35) if i % 2 else rnd.randrange(LIMIT + 1)
        check(fn, pack(now, rows), rnd.choice([31, 32, 48, 75]))
        count += 1
    return count + guard_edges(fn)


def main():
    fn = ctypes.CDLL(str(Path(sys.argv[1]).resolve())).f0
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
    fn.restype = ctypes.c_uint32
    if len(sys.argv) == 3:
        assert sys.argv[2] == "--expect-newest-tie"
        try:
            check(fn, pack(0, [(5, 17), (5, 2)]), RESULT.size)
        except AssertionError:
            print("timer-first: rejected newest-on-tie negative control")
            return
        raise AssertionError("newest-on-tie control unexpectedly passed")
    print(f"timer-first: {exercise(fn)} native ABI cases passed")


if __name__ == "__main__":
    main()
