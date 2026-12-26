#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare memory/paging coordination to the original pair of real HIA providers."""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from build_disk_init_boot_observe import inputs
from disk_init_boot_observe import require
from disk_init_memory_paging import SYMBOL, PROVIDERS, compile_coordinator
from hia_link_views_support import GuardedView
from test_disk_init_pmm_reference import boot_fixture

MASK = 2**64 - 1
SIZES = (184240, 32, 32)


def functions(path):
    library = C.CDLL(str(path))
    result = []
    for name, count in ((SYMBOL, 3), (PROVIDERS[0], 3), (PROVIDERS[1], 2)):
        fn = getattr(library, name)
        fn.argtypes = [C.c_void_p, C.c_size_t] * count
        fn.restype = C.c_uint64
        result.append(fn)
    return result


def initial(layout, counter, mode):
    data = bytearray(SIZES[0])
    end, pml4, copy = 0x4D2000, 0x41F000, 0x427000
    boot = boot_fixture(kernel_end=end)
    if layout == "shortage":
        boot = boot_fixture([(0xC01000, 5 * 4096, 1, 1)], kernel_end=end)
    data[167856:] = boot
    # Startup + 57264 contains the paging header and then the first-claim
    # work area. The PMM provider must fill the latter before paging.
    struct.pack_into("<8Q", data, 57264, 3, 0x100000, end, pml4, 0, 0, 0, copy)
    struct.pack_into("<2Q", data, 272, counter, MASK)
    entries = [0] * 3072
    entries[0] = (pml4 + 4096) | 7
    entries[256] = (pml4 + 4096) | 3
    entries[512] = (pml4 + 8192) | 7
    for i in range(512):
        entries[1024 + i] = (i << 21) | 0x83 | mode
    struct.pack_into("<3072Q", data, 126896, *entries)
    counters = struct.pack("<4Q", counter, MASK, counter, MASK)
    receipt = bytes(32)
    mutation = {"busy-metadata": 8112, "busy-claim": 57328, "bad-boot": 167888,
                "bad-request": 57264, "bad-tables": 126896 + 24575}
    if layout in mutation:
        data[mutation[layout]] ^= 1
    elif layout == "busy-receipt":
        receipt = bytes([0x55]) * 32
    return bytes(data), counters, receipt


def reference(memory, paging, before):
    # Invoke the two retained public entry points separately with the exact
    # pointers that the previous assembly would have supplied.
    startup, counters, receipt = [C.create_string_buffer(raw, len(raw)) for raw in before]
    root = C.addressof(startup)
    result = memory(root + 167856, 16384, root + 8112, 61504, counters, 32)
    if result == 0:
        result = paging(root, 184240, receipt, 32)
    return result, (startup.raw, counters.raw, receipt.raw)


def invoke(fn, before, lengths, expected):
    result, after = expected
    views = [GuardedView(data, guard_end=True) for data in before]
    try:
        args = [v for view, size in zip(views, lengths, strict=True) for v in (view.address, size)]
        require(fn(*args) == result, "full-width status differs")
        for view, data in zip(views, after, strict=True):
            view.check(data)
    finally:
        for view in views:
            view.close()


def check(path):
    fn, memory, paging = functions(path)
    counts = {}
    for layout, expected in (("success", 0), ("busy-metadata", -16), ("bad-boot", -22),
                             ("busy-claim", -16), ("shortage", -12), ("bad-request", 2),
                             ("bad-tables", 3), ("busy-receipt", 4)):
        counts[layout] = 0
        for counter in (0, 1, MASK - 1, MASK):
            for mode in (0, 0x20, 0x40, 0x60):
                before = initial(layout, counter, mode)
                comparison = reference(memory, paging, before)
                require(comparison[0] == expected & MASK, f"{layout} status {comparison[0]:#x}")
                invoke(fn, before, SIZES, comparison)
                counts[layout] += 1
    counts["shape"] = 0
    for i, wanted in enumerate(SIZES):
        for size in (0, wanted - 1, wanted + 1, (1 << 32) + wanted, MASK):
            lengths = list(SIZES)
            lengths[i] = size
            before = initial("success", MASK, 0x60)
            invoke(fn, before, lengths, ((-22) & MASK, before))
            counts["shape"] += 1
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memory-compiler", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        baseline, objects, _ = inputs(directory)
        _, graph = compile_coordinator(directory, args.memory_compiler, args.core_compiler,
                                       objects, baseline)
        counts = check(graph["linked"]["path"])
        print(json.dumps(dict(status="PASS", cases=counts, total=sum(counts.values()),
                              objects=graph["prelink"]["objects"]), sort_keys=True))
