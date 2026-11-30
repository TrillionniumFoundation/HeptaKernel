#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Drive the actual HIA arm and pop ELF entries through their ctypes ABI."""
import ctypes
import random
import struct
import sys
from pathlib import Path

from test_timer_pop import GEN_MAX, LIMIT, N, PAIR, RESULT, STATE_BYTES, oracle, state

REQ = struct.Struct("<QQQ")
RED = b"\xc7"


def arm_oracle(request, memory, capacity):
    def refused(code):
        return code, RESULT.pack(code, 0, 0, 0), memory

    if capacity < RESULT.size:
        return 1, b"", memory
    if len(request) != REQ.size or len(memory) != STATE_BYTES:
        return refused(2)
    expected, expiry, token = REQ.unpack(request)
    generation, count = PAIR.unpack_from(memory)
    if count > N or expiry > LIMIT or token == 0:
        return refused(2)
    if expected != generation:
        return refused(5)
    stop = PAIR.size * (1 + count)
    rows = list(PAIR.iter_unpack(memory[PAIR.size:stop]))
    if any(when > LIMIT or t == 0 for when, t in rows):
        return refused(2)
    if count == N:
        return refused(7)
    if generation == GEN_MAX:
        return refused(6)
    after = PAIR.pack(generation + 1, count + 1) + memory[PAIR.size:stop]
    after += PAIR.pack(expiry, token) + memory[stop + PAIR.size:]
    return 0, RESULT.pack(0, generation + 1, token, expiry), after


def bind(path):
    fn = ctypes.CDLL(str(Path(path).resolve())).f0
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
    fn.restype = ctypes.c_uint32
    return fn


class Live:
    def __init__(self, memory):
        self.model = memory
        self.count = 0
        self.storage = self.make(memory, 7, 9)

    @staticmethod
    def make(payload, before, after):
        raw = RED * before + payload + RED * after
        return ctypes.create_string_buffer(raw, len(raw))

    def call(self, fn, ref, request, cap=32):
        src = self.make(request, 3, 11)
        rep = self.make(RED * cap, 5, 13)
        ops = ref(request, self.model, cap)
        rc = fn(ctypes.addressof(src) + 3, len(request),
                ctypes.addressof(rep) + 5, cap,
                ctypes.addressof(self.storage) + 7, len(self.model))
        code, reply, after = ops
        assert (rc, rep.raw) == (code, RED * 5 + reply + RED * (cap + 13 - len(reply))), (
            "native response", rc, code, request.hex())
        assert self.storage.raw == RED * 7 + after + RED * 9, (
            "native state", request.hex())
        assert src.raw == RED * 3 + request + RED * 11
        self.model = after
        self.count += 1
        return code

    def generation(self):
        return PAIR.unpack_from(self.model)[0]


def exercise(arm, pop):
    calls = 0
    for gen in (0, 1, GEN_MAX - 1, GEN_MAX):
        for rows in ([], [(4, 8)], [(0, 5)] * N, [(0, 2), (1, 0)],
                     [(0, 2), (LIMIT + 1, 9)], [(0, 1)] * (N - 1) + [(4, 0)]):
            for expiry, token in ((0, 1), (LIMIT, GEN_MAX), (LIMIT + 1, 1), (4, 0)):
                for want in (gen, (gen + 1) & GEN_MAX):
                    for cap in (0, 31, 32, 47):
                        Live(state(gen, rows)).call(arm, arm_oracle, REQ.pack(want, expiry, token), cap)
                        calls += 1
    for qsize in range(33):
        for ssize in (0, 8, STATE_BYTES - 1, STATE_BYTES, STATE_BYTES + 1):
            payload = (state(0, []) + b"X")[:ssize]
            Live(payload).call(arm, arm_oracle, bytes(qsize) if qsize != 24 else REQ.pack(0, 1, 2))
            calls += 1
    for declared in (129, GEN_MAX):
        Live(state(0, [], declared)).call(arm, arm_oracle, REQ.pack(0, 1, 2))
        calls += 1
    # A tie must retain enrollment order, not the numeric token order.
    live = Live(state(0, []))
    for t in range(N, 0, -1):
        assert live.call(arm, arm_oracle, REQ.pack(live.generation(), 4, t)) == 0
    assert live.call(arm, arm_oracle, REQ.pack(live.generation(), 4, 999)) == 7
    for _ in range(N):
        assert live.call(pop, oracle, PAIR.pack(live.generation(), 4)) == 0
    calls += live.count
    rng = random.Random(0xBA72C)
    for _ in range(24):
        live = Live(state(0, []))
        for step in range(256):
            g = live.generation()
            if rng.randrange(4):
                q = REQ.pack(g, rng.randrange(1, 40), step + 1)
                f, ref = arm, arm_oracle
            else:
                q = PAIR.pack(g, rng.randrange(40))
                f, ref = pop, oracle
            if live.call(f, ref, q) == 0:
                assert live.call(f, ref, q) == 5
        while live.call(pop, oracle, PAIR.pack(live.generation(), LIMIT)) == 0:
            pass
        calls += live.count
    return calls


def runner():
    if len(sys.argv) not in (3, 4) or sys.flags.optimize:
        raise SystemExit("usage: test_timer_arm.py ARM.so POP.so [--expect-lost-generation]")
    arm, pop = (bind(p) for p in sys.argv[1:3])
    if len(sys.argv) == 4:
        if sys.argv[3] != "--expect-lost-generation":
            raise SystemExit("unexpected mode")
        try:
            Live(state(6, [])).call(arm, arm_oracle, REQ.pack(6, 8, 9))
        except AssertionError as err:
            assert err.args[0][0] == "native response"
            print("native no-generation-advance control rejected")
            return
        raise AssertionError("lost generation advance escaped")
    print(f"PASS native arm/pop shared-buffer ABI: {exercise(arm, pop)} calls")


if __name__ == "__main__":
    runner()
