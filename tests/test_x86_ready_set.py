#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the x86 ready set and check wake/switch races at its native ABI."""
import argparse
import collections
import ctypes as C
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import random
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_x86_run_queue import COMPILER, run, require

SOURCE = HERE.parent / "src/x86_ready_set_v1.hepta"
HARNESS = HERE / "fixtures/x86_ready_set_threads.c"
OBJECT = "1904357784f9b6b91e5a1b99c8890497beb74b53ab178e1714887e5947bc56e7"
LIMIT = (1 << 39) - 1


@dataclass
class Task:
    id: int
    generation: int = 1
    state: int = 0
    cpu: int = -1

    def ticket(self):
        return (self.generation << 24) | ((self.cpu + 1) << 16) | (self.id << 8)


def serial(library):
    lib = C.CDLL(str(library))
    create, wake, take, finish = lib.f0, lib.f1, lib.f2, lib.f3
    for fn, length in ((create,3), (wake,4), (take,4), (finish,4)):
        fn.argtypes, fn.restype = [C.c_uint64] * length, C.c_int64
    arena = (C.c_uint64 * 66)()
    arena[0], arena[-1] = 0xfed, 0xdef
    address = C.addressof(arena) + 8
    view = (address, 512)
    require(take(*view, 0, 1) == 0, "empty selection")
    token = (2 << 24) | (1 << 16) | (1 << 8)
    for p, size in ((0,512), (address+1,512), ((1<<64)-504,512), (address,511), (address,513)):
        require(create(p,size,1) == wake(p,size,1,3) == take(p,size,1,1) == finish(p,size,token,1)
                == -22, "invalid mapping")
    for i in (0,65,(1<<64)-1):
        require(create(*view,i) == wake(*view,i,1) == take(*view,0,i) == -22, "task range")
    for mask in (0,4,128,256):
        require(wake(*view,1,mask) == -22, "wake mask")
    require(take(*view,64,1) == finish(*view,token,4) == finish(*view,token|1,1) == -22,
            "CPU, operation or ticket")
    require(not any(arena[1:-1]), "bad input mutated task")
    arena[1] = (LIMIT << 24) | 256
    require(take(*view,0,1) == -75 and arena[1] == (LIMIT << 24) | 256, "generation exhaustion")
    arena[1] = (1 << 24) | 512
    require(take(*view,0,1) == -5 and arena[1] == (1 << 24) | 512, "wrong ID")
    arena[1] = 0
    counts = collections.Counter()
    rng = random.Random(734)
    tasks = [Task(i) for i in range(1,65)]
    for t in tasks:
        require(create(*view,t.id) == 1 and create(*view,t.id) == 0, "task admission")
    held = {}
    stale = []
    for step in range(100000):
        cpu = rng.randrange(16)
        if cpu not in held:
            start = rng.randrange(64)
            t = next((t for t in tasks[start:] + tasks[:start] if not t.state and t.cpu == -1), None)
            selected = take(*view,cpu,start+1)
            if t:
                t.generation += 1
                t.cpu = cpu
                held[cpu] = t
                counts["selected"] += 1
            require(selected == (t.ticket() if t else 0), "cursor or lease")
        else:
            t = held[cpu]
            if not t.state and rng.getrandbits(1):
                t.state = rng.choice((1,2))
                require(finish(*view,t.ticket(),t.state) == 1 and finish(*view,t.ticket(),t.state) == 0,
                        "sleep publication")
                counts["prepared"] += 1
            else:
                require(finish(*view,t.ticket(),3) == 1, "switch out")
                counts["slept" if t.state else "yielded"] += 1
                stale.append(t.ticket())
                t.cpu = -1
                del held[cpu]
        target, mask = rng.choice(tasks), rng.randrange(1,4)
        expected = bool(target.state & mask)
        require(wake(*view,target.id,mask) == expected, "wake decision")
        if expected:
            counts["early_wake" if target.cpu != -1 else "late_wake"] += 1
            target.state = 0
        if stale:
            require(finish(*view,rng.choice(stale),rng.choice((1,2,3,128))) == 0, "stale owner")
        if step % 64 == 0:
            require(arena[1:-1] == [t.ticket() | t.state for t in tasks], "record mismatch")
    for t in tasks:
        if t.cpu == -1:
            require(wake(*view,t.id,3) == bool(t.state), "final wake")
    # Drain other outstanding owners before choosing a free CPU below.
    for cpu, t in held.items():
        require(finish(*view,t.ticket(),128) == 1, "retire held")
        t.cpu, t.state = -1, 128
    for t in tasks:
        if t.state != 128:
            t.cpu, t.generation = 63, t.generation + 1
            require(take(*view,63,t.id) == t.ticket() and finish(*view,t.ticket(),128) == 1, "retire")
            t.cpu, t.state = -1, 128
        require(create(*view,t.id) == wake(*view,t.id,3) == 0, "retired slot reused")
    require(take(*view,63,64) == 0 and arena[1:-1] == [t.ticket() | 128 for t in tasks]
            and (arena[0],arena[-1]) == (0xfed,0xdef), "final state")
    return dict(counts)


def campaign(compiler, rounds):
    compiler = compiler.resolve(strict=True)
    require(sha256(compiler.read_bytes()).hexdigest() == COMPILER, "compiler")
    program, harness = SOURCE.read_bytes(), HARNESS.read_bytes()
    obj = run(compiler, input=program, env={"PATH": ""})
    require(sha256(obj).hexdigest() == OBJECT and obj == run(compiler, input=program, env={"PATH": ""})
            and sha256(compiler.read_bytes()).hexdigest() == COMPILER, "native implementation")
    with TemporaryDirectory() as tmp:
        unit, lib, exe = (Path(tmp)/s for s in ("ready.o", "ready.so", "race"))
        unit.write_bytes(obj)
        text = run("objdump", "-d", unit)
        require(text.count(b"lock cmpxchg") == text.count(b"cmpxchg") == 10, "atomic lowering")
        run("ld", "-shared", "-z", "noexecstack", "-z", "defs", unit, "-o", lib)
        counts = serial(lib)
        run("cc", "-Wall", "-Wextra", "-Werror", "-std=c11", "-O2", "-pthread", "-Wl,-z,noexecstack",
            unit, HARNESS, "-o", exe)
        race = json.loads(run(exe, str(rounds)))
        require(race["rounds"] == race["cpu0"] + race["cpu1"] == rounds, "race count")
    require(SOURCE.read_bytes() == program and HARNESS.read_bytes() == harness, "source drift")
    return dict(status="PASS", full_linux_acceptance="HOLD", scope="native x86-64 bounded ready set",
                compiler_sha256=COMPILER, source_sha256=sha256(program).hexdigest(), object_sha256=OBJECT,
                harness_sha256=sha256(harness).hexdigest(), serial_steps=100000, transitions=counts, race=race)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--rounds", type=int, default=30000)
    args = p.parse_args()
    require(1 <= args.rounds <= 3000000, "rounds")
    print(json.dumps(campaign(args.compiler,args.rounds), indent=2, sort_keys=True))
