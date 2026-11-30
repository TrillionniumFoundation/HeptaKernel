#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the timer hardware-action plan and queue entries against a list model."""
import random
import struct
import sys

from test_timer_arm import Live, REQ, arm_oracle, bind
from test_timer_cancel import cancel_oracle
from test_timer_pop import GEN_MAX, LIMIT, N, PAIR, STATE_BYTES, oracle, state

PLAN = struct.Struct("<QQQQQQ")


def plan_oracle(q, memory, cap):
    def refusal(code):
        return code, PLAN.pack(code, 0, 0, 0, 0, 0), memory

    if cap < PLAN.size:
        return 1, b"", memory
    if len(q) != PAIR.size or len(memory) != STATE_BYTES:
        return refusal(2)
    want, now = PAIR.unpack(q)
    gen, count = PAIR.unpack_from(memory)
    if count > N or now > LIMIT:
        return refusal(2)
    if want != gen:
        return refusal(5)
    rows = list(PAIR.iter_unpack(memory[PAIR.size:PAIR.size * (1 + count)]))
    if any(when > LIMIT or token == 0 for when, token in rows):
        return refusal(2)
    if not rows:
        return 0, PLAN.pack(0, gen, 0, 0, 0, 0), memory
    deadline, token = min(rows, key=lambda row: row[0])
    action = 1 if now < deadline else 2
    return 0, PLAN.pack(0, gen, action, token, deadline, max(0, deadline - now)), memory


def exercise(plan, arm, cancel, pop):
    calls = 0
    for gen in (0, 1, GEN_MAX):
        for rows in ([], [(4, 9), (4, 2), (7, 8)], [(LIMIT, 1)],
                     [(0, 3)] * N, [(0, 2)] * (N - 1) + [(4, 0)],
                     [(3, 2), (LIMIT + 1, 1)]):
            for want in (gen, (gen + 1) & GEN_MAX):
                for now in (0, 3, 4, 5, LIMIT, LIMIT + 1):
                    for cap in (0, 47, 48, 71):
                        Live(state(gen, rows)).call(plan, plan_oracle, PAIR.pack(want, now), cap)
                        calls += 1
    for qsize in range(25):
        for ssize in (0, 8, STATE_BYTES - 1, STATE_BYTES, STATE_BYTES + 1):
            data = (state(0, [(1, 2)]) + b"X")[:ssize]
            Live(data).call(plan, plan_oracle, bytes(qsize), PLAN.size)
            calls += 1
    for declared in (129, GEN_MAX):
        Live(state(0, [], declared)).call(plan, plan_oracle, PAIR.pack(0, 1), PLAN.size)
        calls += 1

    rng = random.Random(0x1A42)
    for _ in range(24):
        live = Live(state(0, []))
        for step in range(256):
            now = step // 8
            gen = live.generation()
            p = PAIR.pack(gen, now)
            _, prediction, _ = plan_oracle(p, live.model, PLAN.size)
            _, _, action, token, deadline, _ = PLAN.unpack(prediction)
            assert live.call(plan, plan_oracle, p, PLAN.size) == 0
            kind = rng.randrange(5)
            if kind == 0 and action != 0:
                rc = live.call(cancel, cancel_oracle, REQ.pack(gen, deadline, token))
                assert rc == 0
            elif kind in (1, 2):
                rc = live.call(arm, arm_oracle, REQ.pack(gen, rng.randrange(40), step + 1))
            else:
                rc = live.call(pop, oracle, p)
                assert (rc == 0) == (action == 2)
            if rc == 0:
                assert live.call(plan, plan_oracle, p, PLAN.size) == 5
            assert live.call(plan, plan_oracle, PAIR.pack(live.generation(), now), PLAN.size) == 0
        calls += live.count
    return calls


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6) or sys.flags.optimize:
        raise SystemExit("usage: test_timer_irq_plan.py PLAN.so ARM.so CANCEL.so POP.so [--negative]")
    plan, arm, cancel, pop = (bind(p) for p in sys.argv[1:5])
    if len(sys.argv) == 6:
        if sys.argv[5] != "--negative":
            raise SystemExit("unexpected mode")
        try:
            Live(state(7, [(5, 2)])).call(plan, plan_oracle, PAIR.pack(7, 5), PLAN.size)
        except AssertionError as exc:
            assert exc.args[0][0] == "native response", exc.args
            print("native missed exact expiry control rejected")
        else:
            raise AssertionError("missed exact expiry control escaped")
    else:
        print(f"PASS native timer IRQ plan and queue ABI: {exercise(plan, arm, cancel, pop)} calls")
