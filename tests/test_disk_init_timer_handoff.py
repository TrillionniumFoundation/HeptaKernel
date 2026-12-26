#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guard timer activation and success-only user handoff using a recording terminal."""
import argparse
import ctypes as C
from itertools import product
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import require, run, digest
import disk_init_timer_handoff as timer
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_timer_handoff_host.c"
MASK = 2**64 - 1
LENGTHS = (16, 512)


def check(fn, trace, result, timer_count, entry_count, status, lengths=LENGTHS, *, fixed=False):
    observation = bytearray(struct.pack("<QQ", timer_count, MASK - 8))
    runtime = bytearray(bytes(range(256)) * 2)
    struct.pack_into("<Q", runtime, 104, entry_count)
    fields = (observation, runtime)
    views = [GuardedView(bytes(data), guard_end=True) for data in fields]
    try:
        trace[:] = [0] * 4
        result.value = status
        expected = (-22) & MASK
        arguments = [0] * 4
        if lengths == LENGTHS:
            arguments = [1, 0x4C1500, 0x4C1000, 0x4C1000]
            expected = status
            struct.pack_into("<2Q", observation, 0, (timer_count + 1) & MASK, status)
            if not status:
                struct.pack_into("<Q", runtime, 16, 11)
                struct.pack_into("<Q", runtime, 104, (entry_count + 1) & MASK)
        roots = () if fixed else (0x4C1500, 0x4C1000)
        actual = fn(views[0].address, lengths[0], views[1].address, lengths[1], *roots)
        require(actual == expected and list(trace) == arguments, "timer result or arguments differ")
        for view, data in zip(views, fields, strict=True):
            view.check(data)
    finally:
        for view in views:
            view.close()


def suite(compiler, output, *, fixed=False):
    obj = timer.compile_timer(output, compiler, fixed=fixed)
    library = output / "timer.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj)
    module = C.CDLL(str(library))
    fn = getattr(module, timer.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 2 + ([] if fixed else [C.c_uint64, C.c_uint64])
    fn.restype = C.c_uint64
    trace = (C.c_uint64 * 4).in_dll(module, "timer_trace")
    result = C.c_uint64.in_dll(module, "timer_result")
    runs = dict(handoff=0, refused=0, invalid=0)
    counts = (0, 1, (1 << 32) - 1, MASK - 1, MASK)
    for a, b, status in product(counts, counts, (0, 1, 1 << 32, 1 << 63, MASK)):
        check(fn, trace, result, a, b, status, fixed=fixed)
        runs["handoff" if status == 0 else "refused"] += 1
    for i, size in enumerate(LENGTHS):
        invalid_values = (0, size - 1, size + 1, size + (1 << 32), MASK)
        if fixed:
            invalid_values = sorted(set(invalid_values) | {size ^ (1 << bit) for bit in range(64)})
        for invalid in invalid_values:
            lengths = list(LENGTHS)
            lengths[i] = invalid
            check(fn, trace, result, MASK, MASK, 0, tuple(lengths), fixed=fixed)
            runs["invalid"] += 1
    return dict(status="PASS", cases=runs, total=sum(runs.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timer-compiler", type=Path, required=True)
    parser.add_argument("--timer-roots", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.timer_compiler, Path(tmp), fixed=args.timer_roots), sort_keys=True))
