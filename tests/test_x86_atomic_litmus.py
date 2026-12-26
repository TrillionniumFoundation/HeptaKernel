#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check short HIA x86 locked-operation traces against all SC interleavings."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_x86_run_queue import COMPILER, run, require

SOURCE = HERE / "fixtures/x86_atomic_litmus.hepta"
HARNESS = HERE / "fixtures/x86_atomic_litmus.c"
OBJECT = "8fc3e76254fcc84576496761dbe462677b1bce50afef9eea356fc24ffaefc697"
# Uppercase tries to change 0 to 1, lowercase observes via CAS(0,0),
# T proposes the lane's 1-based index for the same location x.
CASES = {
    "MP": ("XY", "yx", "--", "--"),
    "SB": ("Xy", "Yx", "--", "--"),
    "LB": ("xY", "yX", "--", "--"),
    "IRIW": ("X-", "Y-", "xy", "yx"),
    "CAS": ("T-", "T-", "T-", "T-"),
}
# A lane packs the first old value low and the second in its high nibble.
# Every observation includes both final words as well as four lane returns.
FORBIDDEN = {
    "MP": (0, 1, 0, 0, 1, 1),
    "SB": (0, 0, 0, 0, 1, 1),
    "LB": (1, 1, 0, 0, 1, 1),
    "IRIW": (0, 0, 1, 1, 1, 1),
    "CAS": (0, 0, 1, 1, 1, 0),
}


def interleavings(lanes):
    results = Counter()

    def visit(pc, memory, observed):
        if all(pc[i] == len(lane) for i, lane in enumerate(lanes)):
            results[(*observed, *memory)] += 1
            return
        for i, lane in enumerate(lanes):
            if pc[i] == len(lane):
                continue
            operation = lane[pc[i]]
            address = 1 if operation in "yY" else 0
            old = memory[address]
            registers, words, following = observed.copy(), memory.copy(), pc.copy()
            registers[i] |= old << (4 * pc[i])
            if not old:
                words[address] = i + 1 if operation == "T" else int(operation.isupper())
            following[i] += 1
            visit(following, words, registers)

    lanes = tuple(l.rstrip("-") for l in lanes)
    visit([0]*4, [0, 0], [0]*4)
    return results


def campaign(compiler, batches):
    compiler = compiler.resolve(strict=True)
    require(sha256(compiler.read_bytes()).hexdigest() == COMPILER, "compiler changed")
    src = SOURCE.read_bytes()
    harness = HARNESS.read_bytes()
    unit = run(compiler, input=src, env={"PATH": ""})
    require(sha256(unit).hexdigest() == OBJECT and run(compiler, input=src, env={"PATH": ""}) == unit,
            "litmus object changed")
    require(sha256(compiler.read_bytes()).hexdigest() == COMPILER, "compiler drift")
    cases = {}
    with TemporaryDirectory() as tmp:
        obj, runner = Path(tmp)/"unit.o", Path(tmp)/"run"
        obj.write_bytes(unit)
        text = run("objdump", "-d", obj)
        require(text.count(b"cmpxchg") == text.count(b"lock cmpxchg") == 2, "atomic lowering")
        run("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-Wl,-z,noexecstack", HARNESS, obj, "-o", runner)
        for name, lanes in CASES.items():
            allowed = interleavings(lanes)
            require(FORBIDDEN[name] not in allowed, "model admitted forbidden " + name)
            block = run(runner, str(batches), *lanes)
            require(len(block) == 6 * batches * 256, "incomplete trace")
            seen = Counter(struct.iter_unpack("6B", block))
            require(seen.keys() <= allowed.keys(), "unexpected " + name + " observation")
            cases[name] = dict(lanes=lanes, schedules=sum(allowed.values()), trials=sum(seen.values()),
                               outcomes=[dict(bytes=list(k), schedules=allowed[k], count=seen[k])
                                         for k in sorted(allowed)])
    require(SOURCE.read_bytes() == src and HARNESS.read_bytes() == harness, "test sources changed")
    return dict(status="PASS", full_linux_acceptance="HOLD", cases=cases, compiler_sha256=COMPILER,
                source_sha256=sha256(src).hexdigest(), harness_sha256=sha256(harness).hexdigest(),
                object_sha256=OBJECT, scope="host x86-64 locked CAS only, sequential consistency oracle",
                trials=sum(v["trials"] for v in cases.values()))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--batches", type=int, default=1024)
    args = p.parse_args()
    require(1 <= args.batches <= 4096, "batch count")
    print(json.dumps(campaign(args.compiler, args.batches), indent=2, sort_keys=True))
