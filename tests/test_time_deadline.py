#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the real HIA timeout arithmetic against Python integer semantics."""
import ctypes
import mmap
import random
import struct
import sys
from pathlib import Path

NSEC = 10**9
LIMIT = (1 << 63) - 1
SIGN = LIMIT + 1
SENTINEL = b"\xa5"
ABI = struct.Struct("<QQQQ")
RESULT = struct.Struct("<QQQ")


def expected(payload, capacity):
    if capacity < RESULT.size:
        return 1, b""
    if len(payload) != ABI.size:
        return 2, RESULT.pack(2, 0, 0)
    seconds, nanos, now, mode = ABI.unpack(payload)
    if seconds >= SIGN or nanos >= NSEC or now >= SIGN or mode not in (0, 1):
        return 2, RESULT.pack(2, 0, 0)
    value = LIMIT if seconds >= LIMIT // NSEC else seconds * NSEC + nanos
    end = value if mode else min(LIMIT, now + value)
    return 0, RESULT.pack(0, end, max(0, end - now))


def check(fn, payload, capacity):
    before = SENTINEL * 7 + payload + SENTINEL * 13
    source = ctypes.create_string_buffer(before, len(before))
    output = ctypes.create_string_buffer(SENTINEL * (capacity + 20), capacity + 20)
    unused = ctypes.create_string_buffer(SENTINEL * 5, 5)
    start = ctypes.addressof(output) + 9
    status, written = expected(payload, capacity)
    got = fn(ctypes.addressof(source) + 7, len(payload), start, capacity,
             ctypes.addressof(unused), 5)
    assert got == status and output.raw == (
        SENTINEL * 9 + written + SENTINEL * (capacity + 11 - len(written))
    ), (payload.hex(), capacity, got, output.raw.hex(), status, written.hex())
    assert source.raw == before
    assert unused.raw == SENTINEL * 5


def guard_edges(fn):
    # Valid payload/reply abut inaccessible pages, and input is read-only.
    libc = ctypes.CDLL(None, use_errno=True)
    protect = libc.mprotect
    protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    protect.restype = ctypes.c_int
    page = mmap.PAGESIZE
    with mmap.mmap(-1, 4 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mem:
        addr = ctypes.addressof(ctypes.c_char.from_buffer(mem))
        wire, out = addr + page - ABI.size, addr + 3 * page - RESULT.size
        payload = ABI.pack(0, 2, LIMIT - 1, 0)
        ctypes.memmove(wire, payload, len(payload))
        assert protect(addr, page, mmap.PROT_READ) == 0
        assert protect(addr + page, page, 0) == 0
        assert protect(addr + 3 * page, page, 0) == 0
        status, reply = expected(payload, RESULT.size)
        assert fn(wire, len(payload), out, RESULT.size, addr + page, 0) == status
        assert ctypes.string_at(out, RESULT.size) == reply
        # Short reply cannot read the request or touch its output. Short
        # request cannot dereference its pointer even when reply is valid.
        assert fn(addr + page, 0, addr + 3 * page, 0, addr + page, 0) == 1
        assert fn(addr + page, 0, out, RESULT.size, addr + page, 0) == 2
        assert ctypes.string_at(out, RESULT.size) == RESULT.pack(2, 0, 0)
    return 3


def exercise(fn):
    sec_max = LIMIT // NSEC
    seconds = [0, 1, sec_max - 1, sec_max, sec_max + 1, LIMIT, SIGN, 2 * LIMIT + 1]
    nanos = [0, 1, NSEC - 1, NSEC, 2 * LIMIT + 1]
    now = [0, 1, NSEC - 1, NSEC, LIMIT - NSEC, LIMIT - 1, LIMIT, SIGN]
    modes = [0, 1, 2, 2 * LIMIT + 1]
    count = 0
    for s in seconds:
        for n in nanos:
            for clock in now:
                for mode in modes:
                    check(fn, ABI.pack(s, n, clock, mode), RESULT.size)
                    count += 1
    valid = ABI.pack(0, 0, 0, 0)
    for size in range(65):
        for capacity in [0, 1, 23, 24, 25, 64]:
            check(fn, (valid + bytes(64))[:size], capacity)
            count += 1
    rng = random.Random(0x484941)
    for i in range(5000):
        s = rng.randrange(sec_max + 3) if i % 3 else rng.getrandbits(64)
        n = rng.randrange(NSEC + 3) if i % 4 else rng.getrandbits(64)
        clock = rng.randrange(LIMIT + 1) if i % 5 else rng.getrandbits(64)
        check(fn, ABI.pack(s, n, clock, i % 2), rng.randrange(RESULT.size, 41))
        count += 1
    count += guard_edges(fn)
    return count


def main():
    fn = ctypes.CDLL(str(Path(sys.argv[1]).resolve())).f0
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
    fn.restype = ctypes.c_uint32
    if len(sys.argv) == 3:
        assert sys.argv[2] == "--expect-unsafe"
        payload = ABI.pack(LIMIT // NSEC - 1, 0, 0, 1)
        try:
            check(fn, payload, RESULT.size)
        except AssertionError:
            print("time-deadline: rejected early saturation negative control")
            return
        raise AssertionError("early saturation negative control unexpectedly passed")
    print(f"time-deadline: {exercise(fn)} native ABI cases passed")


if __name__ == "__main__":
    main()
