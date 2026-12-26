#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native deadlines on the HIA ready set, including wrap and stale wake races."""
import argparse
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_x86_run_queue import COMPILER, require, run
from test_x86_ready_set import SOURCE

TIMER = HERE.parent / "src/x86_task_timeout_v1.inc.hepta"
HARNESS = HERE / "fixtures/x86_task_timeout_threads.c"
OBJECT = "b6f73e1e6aee709b8ec9b6b4d67423e07dc8efc8b87d1d3ba2c5d15a3066a57d"
MASK = (1 << 64) - 1
INF = MASK >> 1


def program():
    base = SOURCE.read_bytes()
    old = b"exports(f0,f1,f2,f3)"
    require(base.count(old) == 1, "missing ready set")
    return base.replace(old, b"exports(f0,f1,f2,f3,f5,f6)") + TIMER.read_bytes()


def serial(path):
    library = C.CDLL(str(path))
    admit, wake, claim, switch, arm, finish = [getattr(library, f"f{i}") for i in (0, 1, 2, 3, 5, 6)]
    for fn, count in zip((admit, wake, claim, switch, arm, finish), (3, 4, 4, 4, 6, 5)):
        fn.argtypes, fn.restype = [C.c_uint64] * count, C.c_int64
    memory = (C.c_uint64 * 194)()
    memory[0] = 0x1337
    memory[-1] = 0xfeed
    base = C.addressof(memory) + 8
    view = base, 512
    table = base, 1536
    ref = list(memory)
    count = 0

    def check(actual, expected):
        nonlocal count
        require(actual == expected and list(memory) == ref, f"operation {count}: {actual} expected {expected}")
        count += 1

    t = (2 << 24) | 0x10100
    for p, size in ((0, 1536), (base + 1, 1536), (base, 1535), (base, 1544), (MASK - 1023, 1536)):
        check(arm(p, size, t, 0, 1, 2), -22)
        check(finish(p, size, t, 0, 1), -22)
    for ticket in (0, t | 1, t ^ 256, t ^ 65536, t | (64 << 16), t | (64 << 8),
                   t | (1 << 63), t - (1 << 24)):
        check(arm(*table, ticket, 0, 1, 1), -22)
        check(finish(*table, ticket, 0, 0), -22)
    for delay, mode in ((MASK, 1), (1 << 63, 2), (1, 0), (1, 3), (1, 128)):
        check(arm(*table, t, 1, delay, mode), -22)
    check(arm(*table, t, 1, 1, 1), -116)
    check(finish(*table, t, 1, 2), -22)
    check(finish(*table, t, 1, 0), -116)
    for task in range(1, 65):
        ref[task] = (1 << 24) | task << 8
        check(admit(*view, task), 1)
    rng = random.Random(702401)
    wraps = early = infinite = 0
    for turn in range(256):
        outstanding = []
        for task in range(1, 65):
            cpu = (task + turn) % 64
            ticket = ((turn + 2) << 24) | ((cpu + 1) << 16) | (task << 8)
            ref[task] = ticket
            check(claim(*view, cpu, task), ticket)
            mode = 1 + ((task + turn) % 2)
            delay = rng.choice((0, 1, 2, 19, 300, 1 << 32, INF - 1, INF))
            now = rng.choice((MASK - 5, MASK, 0, rng.getrandbits(64)))
            idx = 65 + 2 * (task - 1)
            ref[task] |= mode
            ref[idx] = ticket | mode | (4 if delay == INF else 0)
            ref[idx + 1] = 0 if delay == INF else (now + delay) & MASK
            wraps += int(delay < INF and now + delay > MASK)
            infinite += int(delay == INF)
            check(arm(*table, ticket, now, delay, mode), 1)
            check(arm(*table, ticket, now, delay, mode), -16)
            check(finish(*table, ticket + (1 << 24), now, 1), -116)
            release = rng.randrange(2)
            if release:
                ref[task] &= ~(255 << 16)
                check(switch(*view, ticket, 3), 1)
            outstanding.append((task, ticket, mode, delay, now, idx, release))
        rng.shuffle(outstanding)
        for task, ticket, mode, delay, now, idx, release in outstanding:
            if delay:
                check(finish(*table, ticket, (now + delay - 1) & MASK, 0), -11)
            cancel = int(delay == INF or rng.randrange(2))
            elapsed = rng.randrange(delay + 1) if cancel else delay + rng.randrange(4)
            remaining = INF if delay == INF else max(delay - elapsed, 0)
            early += int(0 < remaining < INF)
            stamp = (now + elapsed) & MASK
            ref[task] &= ~255
            ref[idx] = ticket | 128
            check(finish(*table, ticket, stamp, cancel), remaining)
            check(finish(*table, ticket, stamp, 1), -116)
            check(arm(*table, ticket, stamp, 1, 1), -16)
            if not release:
                ref[task] &= ~(255 << 16)
                check(switch(*view, ticket, 3), 1)
    # A separate event wakes the sleeper before the old timer runs.
    for task in range(1, 65):
        idx = 65 + 2 * (task - 1)
        first = (258 << 24) | (1 << 16) | (task << 8)
        second = (259 << 24) | (2 << 16) | (task << 8)
        ref[task] = first
        check(claim(*view, 0, task), first)
        ref[task] |= 1
        ref[idx:idx + 2] = first | 1, 17
        check(arm(*table, first, 7, 10, 1), 1)
        ref[task] &= ~(255 << 16)
        check(switch(*view, first, 3), 1)
        ref[task] &= ~255
        check(wake(*view, task, 3), 1)
        ref[task] = second
        check(claim(*view, 1, task), second)
        ref[task] |= 1
        check(switch(*view, second, 1), 1)
        ref[idx] = first | 128
        check(finish(*table, first, 17, 0), 0)
        ref[task] = (second & ~(255 << 16)) | 128
        check(switch(*view, second, 128), 1)
    return dict(operations=count, tasks=64, waits=64 * 256, wraps=wraps,
                infinite=infinite, early=early, stale_after_redispatch=64)


def campaign(compiler, rounds):
    require(3 <= rounds <= 10000000 and rounds % 3 == 0, "races need three equal phases")
    code = program()
    require(sha256(compiler.read_bytes()).hexdigest() == COMPILER, "compiler differs")
    with TemporaryDirectory() as tmp:
        obj, lib, exe = [Path(tmp, name) for name in ("time.o", "time.so", "race")]
        raw = run(compiler, cwd=tmp, input=code, env={"PATH": ""})
        require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, cwd=tmp, input=code, env={"PATH": ""}),
                "timeout object differs")
        obj.write_bytes(raw)
        asm = run("objdump", "-d", obj)
        require(asm.count(b"lock cmpxchg") == asm.count(b"cmpxchg") == 24, "atomic lowering")
        run("ld", "-shared", "-z", "noexecstack", "-z", "defs", "-o", lib, obj)
        model = serial(lib)
        run("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", HARNESS, obj, "-o", exe)
        expires, cancels = map(int, run(exe, str(rounds)).split())
        require(expires + cancels == rounds, "missing completion")
    require(program() == code and sha256(compiler.read_bytes()).hexdigest() == COMPILER, "input drift")
    return dict(status="PASS", full_linux_acceptance="HOLD", serial=model,
                race=dict(rounds=rounds, expiry=expires, cancellation=cancels),
                object_sha256=OBJECT, compiler_sha256=COMPILER, source_sha256=sha256(code).hexdigest(),
                harness_sha256=sha256(HARNESS.read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=60000)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler.resolve(strict=True), args.rounds), indent=2, sort_keys=True))
