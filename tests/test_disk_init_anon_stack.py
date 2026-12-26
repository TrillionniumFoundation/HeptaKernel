#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual stack providers after a controlled anonymous initialization."""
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
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require, run
import disk_init_anon_stack as owner
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_anon_stack_host.c"
MASK = 2**64 - 1
BASE, ENTRY, PHDR = 0x40002000, 0x40000100, 0x40000040
LENGTHS = (69584, 1216, 4096)
SYSTEM = 3984
POOL, CLAIM = SYSTEM + 40960, SYSTEM + 53312


def check(fn, trace, result, anon_count, stack_count, status, malformed=False, lengths=LENGTHS):
    early = bytearray(b"\xa5" * LENGTHS[0])
    late = bytearray(b"\x5a" * LENGTHS[1])
    page = bytearray(b"\xcc" * LENGTHS[2])
    early[POOL], early[POOL + 12287] = 0x12, 0x23
    early[CLAIM], early[CLAIM + 12287] = 0x34, 0x45
    struct.pack_into("<Q", early, 96, stack_count)
    struct.pack_into("<Q", late, 1200, anon_count)
    struct.pack_into("<5Q", late, 32, BASE + int(malformed), ENTRY, PHDR, 56, 2)
    data = (early, late, page)
    views = [GuardedView(bytes(value), guard_end=True) for value in data]
    try:
        trace[:] = [0] * 7
        result.value = status
        expected = -22 & MASK
        wanted = [0] * 7
        if lengths == LENGTHS:
            address = views[0].address
            wanted = [1, address + POOL, 12288, address + CLAIM, 12288, address + SYSTEM, 40960]
            expected = status
            early[SYSTEM], early[SYSTEM + 40959] = 0x12 ^ 0x34, 0x23 ^ 0x45
            struct.pack_into("<2Q", late, 1200, (anon_count + 1) & MASK, status)
            if not status:
                expected = 3 if malformed else 0
                struct.pack_into("<Q", early, 16, 9 if malformed else 10)
                struct.pack_into("<Q", early, 96, (stack_count + 1) & MASK)
                if not malformed:
                    struct.pack_into("<Q", early, 176, BASE + 3904)
                    struct.pack_into("<2Q", late, 72, BASE + 3904, 192)
                    page[:] = bytes(4096)
                    struct.pack_into("<16Q", page, 3904, 1, BASE + 4032, 0, 0, 3, PHDR, 4, 56,
                                     5, 2, 6, 4096, 9, ENTRY, 0, 0)
                    page[4032:4042] = b"/bin/init\x00"
        actual = fn(views[0].address, lengths[0], views[1].address, lengths[1], views[2].address, lengths[2])
        require(actual == expected and list(trace) == wanted, "status or anonymous initializer arguments differ")
        for view, value in zip(views, data, strict=True):
            view.check(value)
    finally:
        for view in views:
            view.close()


def suite(compiler, output):
    _, objects, _ = inputs(output)
    obj, info = owner.compile_owner(output, compiler, objects)
    library = output / "anon-stack.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, objects[82], objects[31])
    module = C.CDLL(str(library))
    fn = getattr(module, owner.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint64
    trace = (C.c_uint64 * 7).in_dll(module, "anon_trace")
    result = C.c_uint64.in_dll(module, "anon_result")
    cases = dict(success=0, anon_error=0, stack_error=0, invalid=0)
    counts = (0, 1, (1 << 32) - 1, MASK - 1, MASK)
    for a, b in product(counts, counts):
        check(fn, trace, result, a, b, 0)
        cases["success"] += 1
        check(fn, trace, result, a, b, 0, malformed=True)
        cases["stack_error"] += 1
        for status in (1, 1 << 32, 1 << 63, MASK):
            check(fn, trace, result, a, b, status)
            cases["anon_error"] += 1
    for i, size in enumerate(LENGTHS):
        for invalid in (0, size - 1, size + 1, size + (1 << 32), MASK):
            lengths = list(LENGTHS)
            lengths[i] = invalid
            check(fn, trace, result, MASK, MASK, 0, lengths=tuple(lengths))
            cases["invalid"] += 1
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=info["object_sha256"],
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--anon-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.anon_compiler, Path(tmp)), sort_keys=True))
