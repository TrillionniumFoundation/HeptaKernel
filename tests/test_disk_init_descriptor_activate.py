#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check actual descriptor table publication with two recording activation terminals."""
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
import disk_init_descriptor_activate as descriptor
from hia_link_views_support import GuardedView

STUB = ROOT / "tests/fixtures/disk_init_descriptor_activate_host.c"
MASK = 2**64 - 1
LENGTHS = (2136, 4248, 72)
TARGETS = [0x100000 + i * 16 for i in range(256)]
ERRORS = {"version": 2, "idt": 3, "gdt": 3, "target": 4}


def fixtures(count, idtr, mode):
    request = bytearray(struct.pack("<267Q", 2, 0x100000, 0x4D2000, 0x400000, 0x425000, 0x426000,
                                    0x43D000, 0x441000, 0x481000, 0x4C1000, *TARGETS, idtr))
    early = bytearray(4200) + struct.pack("<6Q", count, 0xAABBCCDD, count, MASK, count, 1 << 32)
    gdt = bytearray(struct.pack("<9Q", 0, 0xCF9A000000FFFF, 0xCF92000000FFFF, 0xAF9A000000FFFF,
                                0, 0, 0, 0xCFF2000000FFFF, 0xAFFA000000FFFF))
    if mode == "version":
        request[0] ^= 1
    elif mode == "idt":
        early[4199] = 1
    elif mode == "gdt":
        gdt[71] ^= 1
    elif mode == "target":
        struct.pack_into("<Q", request, 2120, 0)
    return request, early, gdt


def published(early, gdt):
    for i, address in enumerate(TARGETS):
        struct.pack_into("<HHBBHII", early, 16 * i, address & 0xffff, 24, int(i != 32),
                         0x8e, (address >> 16) & 0xffff, address >> 32, 0)
    struct.pack_into("<Q", early, 4100, 0x4C1000)
    struct.pack_into("<Q", early, 4132, 0x441000)
    struct.pack_into("<H", early, 4198, 104)
    struct.pack_into("<Q", gdt, 8, 0xAF9A000000FFFF)
    struct.pack_into("<QQ", gdt, 32, 0x890000000067 | (0x426000 << 16), 0)


def check(fn, trace, statuses, count, idtr, idt_status, tss_status, mode="normal", lengths=LENGTHS):
    data = fixtures(count, idtr, mode)
    views = [GuardedView(bytes(value), readonly=(i == 0), guard_end=True) for i, value in enumerate(data)]
    try:
        trace[:] = [0] * 5
        statuses[:] = [idt_status, tss_status]
        _, early, gdt = data
        expected = (-22) & MASK
        wanted = [0] * 5
        if lengths == LENGTHS:
            expected = ERRORS.get(mode, 0)
            next_count = (count + 1) & MASK
            struct.pack_into("<QQ", early, 4200, next_count, expected)
            if not expected:
                published(early, gdt)
                expected = idt_status
                wanted = [1, idtr, 0, 0, 1]
                struct.pack_into("<QQ", early, 4216, next_count, idt_status)
                if not expected:
                    expected = tss_status
                    wanted = [1, idtr, 1, 32, 12]
                    struct.pack_into("<QQ", early, 4232, next_count, tss_status)
        actual = fn(views[0].address, lengths[0], views[1].address, lengths[1], views[2].address, lengths[2])
        require(actual == expected and list(trace) == wanted, "unexpected descriptor status or activation")
        for view, value in zip(views, data, strict=True):
            view.check(value)
    finally:
        for view in views:
            view.close()


def suite(compiler, output):
    _, objects, _ = inputs(output)
    obj, info = descriptor.compile_descriptor(output, compiler, objects)
    library = output / "descriptor.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", library, STUB, obj, objects[94], objects[51])
    module = C.CDLL(str(library))
    fn = getattr(module, descriptor.SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint64
    trace = (C.c_uint64 * 5).in_dll(module, "descriptor_trace")
    statuses = (C.c_uint64 * 2).in_dll(module, "descriptor_status")
    cases = dict(success=0, idt_error=0, tss_error=0, table_error=0, invalid=0)
    counts = (0, 1, (1 << 32) - 1, MASK - 1, MASK)
    for count, idtr in product(counts, (0x314050, 0xFEDCBA9876543210)):
        for mode in ERRORS:
            check(fn, trace, statuses, count, idtr, 0, 0, mode)
            cases["table_error"] += 1
        for status in (0, 1, 1 << 32, 1 << 63, MASK):
            check(fn, trace, statuses, count, idtr, 0, status)
            cases["tss_error" if status else "success"] += 1
            if status:
                check(fn, trace, statuses, count, idtr, status, 0)
                cases["idt_error"] += 1
    for i, size in enumerate(LENGTHS):
        for invalid in (0, size - 1, size + 1, size + (1 << 32), MASK):
            lengths = list(LENGTHS)
            lengths[i] = invalid
            check(fn, trace, statuses, MASK, MASK, 0, 0, lengths=tuple(lengths))
            cases["invalid"] += 1
    return dict(status="PASS", cases=cases, total=sum(cases.values()), object_sha256=info["object_sha256"],
                privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--descriptor-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.descriptor_compiler, Path(tmp)), sort_keys=True))
