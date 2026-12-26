#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the x86 runnable-token queue at the compiled machine-code boundary."""
import argparse
import collections
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
import random
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/x86_run_queue_v1.hepta"
THREADS = ROOT / "tests/fixtures/x86_run_queue_threads.c"
COMPILER = "b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
OBJECT = "1d2d5be40d2085e48c051cead46f2190611bf2ac0991935e9f43bacac11edbaa"
CAPACITY = 64
LENGTH = 1040
LIMIT = (1 << 63) - 1


def require(value, message):
    if not value:
        raise ValueError(message)


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, check=True, timeout=120, **kwargs).stdout


def serial(path):
    lib = C.CDLL(str(path))
    push, pop = lib.f0, lib.f1
    push.argtypes, pop.argtypes = [C.c_uint64]*3, [C.c_uint64]*2
    push.restype = pop.restype = C.c_int64
    raw = (C.c_uint64*132)()
    raw[0], raw[-1] = 0x1234, 0xabcd
    address = C.addressof(raw)+8
    for ptr, size in ((0,LENGTH), (address+1,LENGTH), (address,LENGTH-1),
                      (address,LENGTH+1), ((1 << 64)-8,LENGTH)):
        require(push(ptr,size,1) == pop(ptr,size) == -22, "shape")
    for token in (0, 1 << 63, (1 << 64)-1):
        require(push(address,LENGTH,token) == -22, "invalid task")
    require(not any(raw[1:-1]), "refused request mutated a slot")
    oracle = collections.deque()
    rng = random.Random(734)
    entered = removed = 0
    for i in range(100000):
        if i < 65 or (i >= 130 and rng.getrandbits(1)):
            value = LIMIT if i == 0 else i+1
            accepted = len(oracle) < CAPACITY
            require(push(address,LENGTH,value) == accepted, "push mismatch")
            if accepted:
                oracle.append(value)
                entered += 1
        else:
            expected = oracle.popleft() if oracle else 0
            require(pop(address,LENGTH) == expected, "FIFO mismatch")
            removed += bool(expected)
        require(raw[1:3] == [entered,removed], "position")
    while oracle:
        require(pop(address,LENGTH) == oracle.popleft(), "drain order")
    require(raw[1] == raw[2] == entered, "position after drain")
    for j in range(CAPACITY):
        uses = (entered + CAPACITY-1 - j) // CAPACITY
        require(raw[3+j*2:5+j*2] == [2*uses,0], "turn after drain")
    require((raw[0],raw[-1]) == (0x1234,0xabcd), "guard")

    def reset():
        C.memset(address, 0, LENGTH)

    # A producer owns position zero but has not published it.
    reset()
    raw[1] = 1
    require(push(address,LENGTH,2) == 1 and pop(address,LENGTH) == 0, "publication hole")
    raw[4], raw[3] = 1, 1
    require([pop(address,LENGTH) for _ in range(3)] == [1,2,0], "FIFO after hole")
    reset()
    for i in range(64):
        require(push(address,LENGTH,i+1) == 1, "fill")
    raw[2] = 1
    require(push(address,LENGTH,65) == 0, "premature reuse")
    raw[4], raw[3] = 0, 2
    require(push(address,LENGTH,65) == 1, "reuse after release")
    require([pop(address,LENGTH) for _ in range(64)] == list(range(2,66)), "reuse order")
    reset()
    raw[1] = raw[2] = LIMIT
    require(push(address,LENGTH,1) == pop(address,LENGTH) == -75, "counter exhaustion")
    reset()
    raw[4] = 17
    require(push(address,LENGTH,10) == -5 and raw[3:5] == [0,17], "refused overwrite")
    reset()
    raw[3] = 1
    require(pop(address,LENGTH) == -5 and raw[3] == 1, "missing published token")
    require((raw[0],raw[-1]) == (0x1234,0xabcd), "guard after controls")
    return entered


def campaign(compiler, rounds):
    compiler = compiler.resolve(strict=True)
    require(sha256(compiler.read_bytes()).hexdigest() == COMPILER, "compiler identity")
    code = SOURCE.read_bytes()
    obj = run(compiler, input=code, env={"PATH": ""})
    require(sha256(obj).hexdigest() == OBJECT and obj == run(compiler, input=code, env={"PATH": ""})
            and SOURCE.read_bytes() == code and sha256(compiler.read_bytes()).hexdigest() == COMPILER,
            "unstable native inputs")
    with TemporaryDirectory() as directory:
        root = Path(directory)
        unit, library, exe = root / "queue.o", root / "queue.so", root / "stress"
        unit.write_bytes(obj)
        machine = run("objdump", "-d", unit)
        require(machine.count(b"lock cmpxchg") == machine.count(b"cmpxchg") == 7, "atomic lowering")
        run("ld", "-shared", "-z", "noexecstack", "-z", "defs", unit, "-o", library)
        entries = serial(library)
        run("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-Wl,-z,noexecstack",
            THREADS, unit, "-o", exe)
        profiles = [(1,1),(4,1),(1,4),(2,2),(4,4),(8,8)]
        results = []
        for p,c in profiles:
            result = json.loads(run(exe, str(p), str(c), str(rounds)))
            require((result["producers"],result["consumers"],result["tasks"]) == (p,c,p*rounds),
                    "incomplete thread run")
            results.append(result)
    return dict(status="PASS", full_linux_acceptance="HOLD", scope="x86-64 userspace pthreads",
                object_sha256=OBJECT, compiler_sha256=COMPILER, source_sha256=sha256(code).hexdigest(),
                serial_steps=100000, serial_tokens=entries, threads=results,
                tokens=sum(r["tasks"] for r in results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=50000)
    args = parser.parse_args()
    require(1 <= args.rounds <= 1000000, "rounds outside test limits")
    print(json.dumps(campaign(args.compiler, args.rounds), sort_keys=True))
