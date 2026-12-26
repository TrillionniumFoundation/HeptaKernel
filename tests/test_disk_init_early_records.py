#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify runtime construction of all early contexts against poisoned guard pages."""
import argparse
import ctypes as C
from itertools import product
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from disk_init_boot_observe import digest, require, run
import disk_init_early_start as owner
import disk_init_early_records as contexts
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_early_start_host.c"
LENGTHS = (4194304, 0x5df000 - 0x4d2000, 184320, 464, 256)
MASK = (1 << 64) - 1


def check(module, views, results, initial, final, sizes=LENGTHS):
    fn = getattr(module, owner.contract.SYMBOL)
    calls = C.c_uint64.in_dll(module, "startup_calls")
    trace = ((C.c_uint64 * 7) * 3).in_dll(module, "startup_trace")
    statuses = (C.c_uint64 * 3).in_dll(module, "startup_status")
    calls.value = 0
    statuses[:] = results
    low, high, storage, log, device = [v.address for v in views]
    expected = []
    C.memmove(storage, initial, len(initial))
    valid = 1050712 <= sizes[0] <= LENGTHS[0] and sizes[1:] == LENGTHS[1:]
    if not valid:
        result = -22 & MASK
    else:
        expected.append([0, low + sizes[0] - 2136, 2136, storage + 151552, 4248, storage, 72])
        if not results[0]:
            expected.append([1, low, 1048576, high, sizes[1], storage + 80, 184240])
            if not results[1]:
                expected.append([2, storage + 80, 184240, log, 464, device, 256])
        result = results[0] or results[1] or results[2]
    actual = fn(*(word for view, n in zip(views, sizes, strict=True) for word in (view.address, n)))
    require(actual == result and calls.value == len(expected) and
            [list(row) for row in trace[:calls.value]] == expected, "wrong early status, order or arguments")
    views[2].check(final if valid else initial)


def suite(output, args):
    objects = []
    for name, compiler, expected, source in (
            ("admit", args.admit_compiler, owner.admit.contract.COMPILER, owner.admit.SOURCE.read_bytes()),
            ("snapcall", args.snapcall_compiler, owner.snapshot.contract.COMPILER, owner.snapshot.source(True))):
        require(digest(compiler) == expected, "provider compiler changed")
        path = output / (name + ".o")
        path.write_bytes(run(compiler.resolve(), input=source, cwd=output, env={"PATH": ""}))
        objects.append(path)
    obj = owner.compile_owner(output, args.early_compiler, *objects)
    raw = contexts.compile_owner(output, args.early_compiler, obj.read_bytes())
    obj.write_bytes(raw)
    library = output / "early.so"
    run("cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, objects[0])
    lib = C.CDLL(str(library))
    fn = getattr(lib, owner.contract.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 5
    fn.restype = C.c_uint64
    cases = dict(descriptor_refused=0, admission_refused=0, resources=0, extents=0)
    words = (0, 1, 16, (1 << 32) - 1, 1 << 32, 1 << 63, MASK)
    for guard_end in (True, False):
        roots = [bytes([i + 1]) * n for i, n in enumerate(LENGTHS)]
        roots[2] = bytes([0xa5 if guard_end else 0x5a]) * LENGTHS[2]
        final = bytearray(roots[2])
        for name, data in contexts.expected().items():
            at, extent = contexts.FIELDS[name]
            require(len(data) == extent, "reference extent changed")
            final[at:at + extent] = data
        views = [GuardedView(data, readonly=i < 2, guard_end=guard_end) for i, data in enumerate(roots)]
        try:
            for result in product(words, repeat=3):
                check(lib, views, result, roots[2], bytes(final))
                cases["descriptor_refused" if result[0] else "admission_refused" if result[1] else "resources"] += 1
            for i, bit in product(range(5), range(64)):
                changed = list(LENGTHS)
                changed[i] ^= 1 << bit
                check(lib, views, (0, 0, 0), roots[2], bytes(final), tuple(changed))
                cases["extents"] += 1
            for low in (1050711, 1050712, 1050713, LENGTHS[0] - 1, LENGTHS[0]):
                check(lib, views, (0, 0, 0), roots[2], bytes(final), (low, *LENGTHS[1:]))
                cases["extents"] += 1
            for i in (0, 1, 3, 4):
                views[i].check(roots[i])
        finally:
            for view in views:
                view.close()
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=digest(obj),
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("early", "admit", "snapcall"):
        parser.add_argument(f"--{name}-compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(Path(tmp), parser.parse_args()), sort_keys=True))
