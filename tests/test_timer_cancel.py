#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise real HIA arm/cancel/pop with shared bytes and a list oracle."""
import random
import sys

from test_timer_arm import Live, REQ, arm_oracle, bind
from test_timer_pop import GEN_MAX, LIMIT, N, PAIR, RESULT, STATE_BYTES, oracle, state


def cancel_oracle(q, memory, cap):
    def refusal(code):
        return code, RESULT.pack(code, 0, 0, 0), memory
    if cap < RESULT.size:
        return 1, b"", memory
    if len(q) != REQ.size or len(memory) != STATE_BYTES:
        return refusal(2)
    want, when, token = REQ.unpack(q)
    gen, count = PAIR.unpack_from(memory)
    if count > N or when > LIMIT or token == 0:
        return refusal(2)
    if want != gen:
        return refusal(5)
    if not count:
        return refusal(3)
    end = (1 + count) * PAIR.size
    rows = list(PAIR.iter_unpack(memory[PAIR.size:end]))
    if any(row[0] > LIMIT or row[1] == 0 for row in rows):
        return refusal(2)
    try:
        rows.remove((when, token))
    except ValueError:
        return refusal(4)
    if gen == GEN_MAX:
        return refusal(6)
    new = PAIR.pack(gen + 1, count - 1) + b"".join(PAIR.pack(*r) for r in rows)
    new += bytes(PAIR.size) + memory[end:]
    return 0, RESULT.pack(0, gen + 1, token, when), new


def exercise(cancel, arm, pop):
    n = 0
    for gen in (0, 1, GEN_MAX - 1, GEN_MAX):
        for rows in ([], [(0, 2)], [(0, 2)] * N, [(0, 2), (1, 4), (0, 2)],
                     [(0, 2), (LIMIT + 1, 4)], [(0, 2)] * (N - 1) + [(0, 0)]):
            for deadline, token in ((0, 2), (1, 4), (LIMIT, GEN_MAX), (LIMIT + 1, 2), (0, 0)):
                for want in (gen, (gen + 1) & GEN_MAX):
                    for cap in (0, 31, 32, 47):
                        Live(state(gen, rows)).call(cancel, cancel_oracle, REQ.pack(want, deadline, token), cap)
                        n += 1
    for qsize in range(33):
        for ssize in (0, 8, STATE_BYTES - 1, STATE_BYTES, STATE_BYTES + 1):
            data = (state(0, [(1, 2)]) + b"X")[:ssize]
            q = (REQ.pack(0, 1, 2) + bytes(9))[:qsize]
            Live(data).call(cancel, cancel_oracle, q)
            n += 1
    for declared in (129, GEN_MAX):
        Live(state(0, [], declared)).call(cancel, cancel_oracle, REQ.pack(0, 1, 2))
        n += 1
    rng = random.Random(0x54D2)
    for _ in range(24):
        live = Live(state(0, []))
        for step in range(384):
            g = live.generation()
            choice = rng.randrange(6)
            if choice < 3:
                q = REQ.pack(g, rng.randrange(7), rng.randrange(1, 10))
                f, ref = arm, arm_oracle
            elif choice == 5:
                q = PAIR.pack(g, rng.randrange(7))
                f, ref = pop, oracle
            else:
                count = PAIR.unpack_from(live.model)[1]
                if count and step % 2:
                    q = REQ.pack(g, *PAIR.unpack_from(live.model, PAIR.size * (1 + rng.randrange(count))))
                else:
                    q = REQ.pack(g, rng.randrange(7), rng.randrange(1, 10))
                f, ref = cancel, cancel_oracle
            if live.call(f, ref, q) == 0:
                assert live.call(f, ref, q) == 5
        while live.call(pop, oracle, PAIR.pack(live.generation(), LIMIT)) == 0:
            pass
        n += live.count
    return n


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5) or sys.flags.optimize:
        raise SystemExit("usage: test_timer_cancel.py CANCEL.so ARM.so POP.so [--negative]")
    cancel, arm, pop = (bind(p) for p in sys.argv[1:4])
    if len(sys.argv) == 5:
        if sys.argv[4] != "--negative":
            raise SystemExit("unexpected mode")
        try:
            Live(state(4, [(0, 7), (1, 8), (0, 7)])).call(cancel, cancel_oracle, REQ.pack(4, 0, 7))
        except AssertionError as exc:
            assert exc.args[0][0] == "native state", exc.args
            print("native newest-duplicate cancellation control rejected")
        else:
            raise AssertionError("newest-duplicate control escaped")
    else:
        print(f"PASS native cancel/arm/pop shared-buffer ABI: {exercise(cancel, arm, pop)} calls")
