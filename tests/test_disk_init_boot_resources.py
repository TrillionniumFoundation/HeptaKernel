#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare single-call HIA startup with separate providers and terminal records."""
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
import disk_init_boot_resources as resources
import test_disk_init_memory_paging as earlier
from test_disk_init_device_activate import MASK, STUBS

LENGTHS = (184240, 464, 256)


def initial(layout, count, mode):
    startup, counters, receipt = earlier.initial(layout, count, mode)
    startup = bytearray(startup)
    struct.pack_into("<Q", startup, 32 + 16, 0xFFFFFFFFFFFFFF01)
    struct.pack_into("<Q", startup, 32 + 48, count)
    journal = bytearray([0x5A] * 464)
    journal[:32] = receipt
    struct.pack_into("<4Q", journal, 32, count, MASK, count, MASK)
    journal[432:] = counters
    return bytes(startup), bytes(journal), bytes([0xA5] * 256)


def reference(memory, paging, before, count, reload, pic, resource_phase):
    startup, journal, ram = before
    if resource_phase:
        startup = bytearray(startup)
        struct.pack_into("<Q", startup, 32 + 16, 2)
        startup = bytes(startup)
    result, (startup, counters, receipt) = earlier.reference(
        memory, paging, (startup, journal[432:], journal[:32]))
    journal = bytearray(journal)
    journal[:32], journal[432:] = receipt, counters
    trace = [0] * 4
    if not result:
        trace = [1 if reload else 12, 0x41F000, 0x41F000, 32]
        struct.pack_into("<2Q", journal, 32, (count + 1) & MASK, reload)
        if not reload:
            struct.pack_into("<2Q", journal, 48, (count + 1) & MASK, pic)
        result = reload or pic
        if not result:
            startup = bytearray(startup)
            struct.pack_into("<Q", startup, 32 + 16, 3)
            struct.pack_into("<Q", startup, 32 + 48, (count + 1) & MASK)
            struct.pack_into("<Q", startup, 32 + 144, 1)
            ram = bytes(256)
    return (result, (startup, journal, ram)), trace


def check_compact(candidate, archived):
    storage, journal, _ = initial("success", MASK, 0x60)
    roots = (storage[167856:], storage[8112:69616], journal[432:])
    require(tuple(map(len, roots)) == (16384, 61504, 32), "wrong test views")
    for index in range(3):
        for bit in range(64):
            sizes = list(map(len, roots))
            sizes[index] ^= 1 << bit
            for fn in (candidate, archived):
                earlier.invoke(fn, roots, sizes, (MASK - 21, roots))


def check(directory, compiler, core, *, resource_phase=False, compact_memory_compiler=None, compact12_compiler=None):
    base, objects, _ = inputs(directory)
    reference_paths = [objects[i] for i in resources.OBJECT_INDICES]
    caller, report = resources.compile_resources(directory, compiler, core, objects, base,
                                                resource_phase=resource_phase,
                                                compact_memory_compiler=compact_memory_compiler,
                                                compact12_compiler=compact12_compiler)
    ordinary = [objects[i] for i in resources.OBJECT_INDICES]
    lib = directory / "transport.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", lib, STUBS, caller, *ordinary)
    module = C.CDLL(str(lib))
    functions = []
    for name, arity in ((resources.SYMBOL, 3), (resources.ALLOCATE, 3), (resources.PUBLISH, 2)):
        fn = getattr(module, name)
        fn.argtypes = [C.c_void_p, C.c_size_t] * arity
        fn.restype = C.c_uint64
        functions.append(fn)
    owner, memory, paging = functions
    if compact_memory_compiler is not None:
        # Invoke the sealed coordinator separately to derive expected bytes.
        previous = directory / "original.so"
        run("cc", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic", "-o", previous, *reference_paths)
        memory = getattr(C.CDLL(str(previous)), resources.ALLOCATE)
        memory.argtypes = [C.c_void_p, C.c_size_t] * 3
        memory.restype = C.c_uint64
        check_compact(functions[1], memory)
    observed = (C.c_uint64 * 4).in_dll(module, "observations")
    statuses = (C.c_uint64 * 2).in_dll(module, "statuses")
    runs = {}
    for layout, expected in (("success", 0), ("busy-metadata", -16), ("bad-boot", -22),
                             ("busy-claim", -16), ("shortage", -12), ("bad-request", 2),
                             ("bad-tables", 3), ("busy-receipt", 4)):
        for count, mode in product((0, 1, MASK - 1, MASK), (0, 0x20, 0x40, 0x60)):
            before = initial(layout, count, mode)
            terminals = [(0, 0), (1 << 32, MASK), (0, 1 << 63)] if not expected else [(MASK, MASK)]
            for reload, pic in terminals:
                observed[:] = (0,) * 4
                statuses[:] = (reload, pic)
                comparison, trace = reference(memory, paging, before, count, reload, pic, resource_phase)
                require(comparison[0] == ((expected & MASK) or reload or pic), "reference status differs")
                earlier.invoke(owner, before, LENGTHS, comparison)
                require(list(observed) == trace, "unexpected privileged terminal call")
                name = layout
                if not expected and (reload or pic):
                    name = "reload-failure" if reload else "pic-failure"
                runs[name] = runs.get(name, 0) + 1
    runs["shape"] = 0
    for i, size in enumerate(LENGTHS):
        for invalid in (0, size - 1, size + 1, size + (1 << 32), MASK):
            lengths = list(LENGTHS)
            lengths[i] = invalid
            before = initial("success", MASK, 0x60)
            observed[:] = (0,) * 4
            earlier.invoke(owner, before, lengths, ((-22) & MASK, before))
            require(list(observed) == [0] * 4, "invalid length reached a terminal")
            runs["shape"] += 1
    if compact_memory_compiler is not None:
        runs["memory_extent_refusals"] = 192
    return dict(status="PASS", object_sha256=report["object_sha256"], cases=runs,
                total=sum(runs.values()), privileged_host_executions=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compact12-compiler", type=Path)
    parser.add_argument("--compact-memory-compiler", type=Path)
    parser.add_argument("--resource-compiler", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--resource-phase", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(check(Path(tmp), args.resource_compiler, args.core_compiler,
                               resource_phase=args.resource_phase, compact_memory_compiler=args.compact_memory_compiler,
                               compact12_compiler=args.compact12_compiler),
                         sort_keys=True))
