#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run native exclusive-owner timer mutation against a Python list oracle."""
import ctypes
import mmap
import random
import struct
import sys
from pathlib import Path

PAIR = struct.Struct("<QQ")
RESULT = struct.Struct("<QQQQ")
LIMIT = (1 << 63) - 1
GEN_MAX = (1 << 64) - 1
N = 128
STATE_BYTES = PAIR.size * (1 + N)
POISON = b"\xc7"


def state(gen, rows, declared=None):
    live = b"".join(PAIR.pack(*row) for row in rows)
    return PAIR.pack(gen, len(rows) if declared is None else declared) + live + (
        POISON * (STATE_BYTES - PAIR.size - len(live))
    )


def oracle(req, st, cap):
    def refused(code):
        return code, RESULT.pack(code, 0, 0, 0), st

    if cap < RESULT.size:
        return 1, b"", st
    if len(req) != PAIR.size or len(st) != STATE_BYTES:
        return refused(2)
    expected, now = PAIR.unpack(req)
    gen, count = PAIR.unpack_from(st)
    if now > LIMIT or count > N:
        return refused(2)
    if expected != gen:
        return refused(5)
    if count == 0:
        return refused(3)
    rows = list(PAIR.iter_unpack(st[PAIR.size:PAIR.size * (1 + count)]))
    if any(when > LIMIT or token == 0 for when, token in rows):
        return refused(2)
    index = sorted(range(len(rows)), key=lambda i: rows[i][0])[0]
    when, token = rows[index]
    if when > now:
        return refused(4)
    if gen == GEN_MAX:
        return refused(6)
    rows.pop(index)
    rest = b"".join(PAIR.pack(*row) for row in rows)
    new_state = PAIR.pack(gen + 1, count - 1) + rest + bytes(PAIR.size)
    new_state += st[PAIR.size * (1 + count):]
    return 0, RESULT.pack(0, gen + 1, token, when), new_state


def check(fn, req, st, cap):
    before = POISON * 3 + req + POISON * 8
    source = ctypes.create_string_buffer(before, len(before))
    out = ctypes.create_string_buffer(POISON * (cap + 14), cap + 14)
    live = ctypes.create_string_buffer(POISON * 7 + st + POISON * 5, len(st) + 12)
    exp, reply, new_state = oracle(req, st, cap)
    got = fn(ctypes.addressof(source) + 3, len(req),
             ctypes.addressof(out) + 5, cap, ctypes.addressof(live) + 7, len(st))
    assert got == exp and out.raw == (
        POISON * 5 + reply + POISON * (cap + 9 - len(reply))
    ), (got, exp, req.hex(), out.raw.hex(), reply.hex())
    assert live.raw == POISON * 7 + new_state + POISON * 5
    assert source.raw == before
    return ctypes.string_at(ctypes.addressof(live) + 7, len(st))


def boundary(fn):
    prot = ctypes.CDLL(None, use_errno=True).mprotect
    prot.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    prot.restype = ctypes.c_int
    ps = mmap.PAGESIZE
    with mmap.mmap(-1, ps * 6, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mem:
        base = ctypes.addressof(ctypes.c_char.from_buffer(mem))
        req, st = PAIR.pack(7, 5), state(7, [(5, i + 1) for i in range(N)])
        rq, out, live = base + ps - len(req), base + ps * 3 - RESULT.size, (
            base + ps * 5 - len(st)
        )
        ctypes.memmove(rq, req, len(req))
        ctypes.memmove(live, st, len(st))
        assert prot(base, ps, mmap.PROT_READ) == 0
        for i in (1, 3, 5):
            assert prot(base + i * ps, ps, 0) == 0
        exp, reply, new_state = oracle(req, st, RESULT.size)
        assert fn(rq, len(req), out, RESULT.size, live, len(st)) == exp
        assert ctypes.string_at(out, RESULT.size) == reply
        assert ctypes.string_at(live, len(st)) == new_state
        assert fn(base + ps, 0, base + ps * 3, 0, base + ps * 5, 0) == 1
        assert fn(base + ps, 0, out, RESULT.size, base + ps * 5, 0) == 2
    return 3


def exercise(fn):
    n = 0
    for gen in [0, 1, GEN_MAX - 1, GEN_MAX]:
        for delta in [0, 1]:
            for now in [0, 1, 9, 10, LIMIT, LIMIT + 1]:
                for rows in [[], [(10, 9), (10, 1)], [(17, 1), (0, 3), (1, 2)],
                             [(0, 2), (0, 0)], [(0, 2), (LIMIT + 1, 3)],
                             [(0, i + 1) for i in range(N)]]:
                    for cap in [31, 32, 39]:
                        check(fn, PAIR.pack((gen + delta) & GEN_MAX, now),
                              state(gen, rows), cap)
                        n += 1
    payload, queue = PAIR.pack(0, 10), state(0, [(1, 10), (2, 20)])
    for req_size in range(30):
        for state_size in (0, 15, STATE_BYTES - 1, STATE_BYTES, STATE_BYTES + 1):
            check(fn, (payload + bytes(30))[:req_size],
                  (queue + b"X")[:state_size], RESULT.size)
            n += 1
    for declared in [129, GEN_MAX]:
        check(fn, payload, state(0, [], declared), RESULT.size)
        n += 1
    rnd = random.Random(0x5A022D)
    for trace in range(70):
        rows = [(rnd.randrange(50), rnd.getrandbits(64) or 1)
                for _ in range(rnd.randrange(1, N + 1))]
        queue = state(0, rows)
        for step in range(len(rows)):
            gen = PAIR.unpack_from(queue)[0]
            queue = check(fn, PAIR.pack(gen, 49), queue, RESULT.size)
            check(fn, PAIR.pack(gen, 49), queue, RESULT.size)  # stale replay
            n += 2
        check(fn, PAIR.pack(len(rows), 49), queue, RESULT.size)
        n += 1
    return n + boundary(fn)


def main():
    fn = ctypes.CDLL(str(Path(sys.argv[1]).resolve())).f0
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
    fn.restype = ctypes.c_uint32
    if len(sys.argv) == 3:
        assert sys.argv[2] == "--expect-lost-generation"
        try:
            check(fn, PAIR.pack(6, 1), state(6, [(1, 22)]), RESULT.size)
        except AssertionError:
            print("timer-pop: rejected skipped generation increment negative control")
            return
        raise AssertionError("lost-generation control unexpectedly passed")
    print(f"timer-pop: {exercise(fn)} native ABI calls passed")


if __name__ == "__main__":
    main()
