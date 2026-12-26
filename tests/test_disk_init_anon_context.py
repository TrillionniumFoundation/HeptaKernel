#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare HIA initialization, stack and context publication to the original provider calls."""
import argparse
import ctypes as C
import itertools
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
from test_disk_init_anon_stack import BASE, ENTRY, PHDR, STUB, MASK, SYSTEM, POOL, CLAIM

SIZES = (69584, 1680, 4096)
REQUEST = (2, 0x100000, 0x4D2000, 0x100340, 0x441000, 0x481000, 0x4C1000, 0, 0x2395DD, 0x4C1500)


def function(module, name, count):
    fn = getattr(module, name)
    fn.argtypes = [C.c_void_p, C.c_size_t] * count
    fn.restype = C.c_uint64
    return fn


def initial(case, count):
    early = bytearray(b"\xa5" * SIZES[0])
    late = bytearray(b"\x5a" * SIZES[1])
    early[POOL], early[POOL + 12287] = 0x12, 0x23
    early[CLAIM], early[CLAIM + 12287] = 0x34, 0x45
    struct.pack_into("<Q", early, 96, count)
    struct.pack_into("<10Q", early, 512, *REQUEST)
    late[:192] = bytes(192)
    struct.pack_into("<9Q", late, 464, ENTRY, 64, 56, 2, BASE, ENTRY, PHDR, 56, 2)
    struct.pack_into("<Q", late, 1264, count)
    struct.pack_into("<Q", late, 1664, count)
    if case == "request":
        early[512] ^= 1
    if case == "startup":
        late[464] ^= 1
    if case == "busy":
        late[191] ^= 1
    if case == "stack":
        late[496] ^= 1
    return bytes(early), bytes(late), b"\xcc" * SIZES[2]


def compare(module, case, count, refusal):
    previous = function(module, owner.INNER, 2)
    stack = function(module, owner.STACK, 3)
    context = function(module, owner.CONTEXT, 2)
    call = function(module, owner.SYMBOL, 3)
    trace = (C.c_uint64 * 7).in_dll(module, "anon_trace")
    C.c_uint64.in_dll(module, "anon_result").value = refusal
    before = initial(case, count)
    roots = [C.create_string_buffer(raw, len(raw)) for raw in before]
    early, late, page = [C.addressof(v) for v in roots]
    trace[:] = [0] * 7
    status = previous(early + SYSTEM, 65600, late + 1664, 16)
    if not status:
        status = stack(early, 512, late + 464, 88, page, 4096)
    if not status:
        status = context(early + 512, 80, late, 1280)
    wanted = {"request": 2, "startup": 3, "busy": 4, "stack": 3}.get(case, 0)
    require(status == (refusal or wanted), f"wrong reference {case} result {status}")
    if not status:
        require(struct.unpack_from("<4Q", roots[1].raw) == (REQUEST[3], REQUEST[5], REQUEST[8], REQUEST[9])
                and struct.unpack_from("<5Q", roots[1].raw, 152) == (ENTRY, 67, 514, BASE + 3904, 59),
                "wrong GS descriptor or IRET frame")
    views = [GuardedView(data, guard_end=True) for data in before]
    try:
        trace[:] = [0] * 7
        actual = call(*[v for view in views for v in (view.address, view.length)])
        address = views[0].address
        require(actual == status and list(trace) == [1, address + POOL, 12288, address + CLAIM, 12288,
                                                      address + SYSTEM, 40960],
                "anonymous provider arguments or full-width status changed")
        for view, expected in zip(views, roots, strict=True):
            view.check(expected.raw)
    finally:
        for view in views:
            view.close()


def suite(compiler, directory):
    _, objects, _ = inputs(directory)
    obj, info = owner.compile_owner(directory, compiler, objects, context=True)
    lib = directory / "context.so"
    run("cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-Wl,-z,defs,-Bsymbolic",
        "-o", lib, STUB, obj, *(objects[i] for i in (85, 82, 31, 83, 52)))
    module = C.CDLL(str(lib))
    counts = dict(invalid=0, anon_error=0)
    for case, count in itertools.product(("success", "request", "busy", "startup", "stack"),
                                         (0, 1, (1 << 32) - 1, MASK - 1, MASK)):
        compare(module, case, count, 0)
        counts[case] = counts.get(case, 0) + 1
        for denial in (1, 1 << 32, 1 << 63, MASK):
            compare(module, case, count, denial)
            counts["anon_error"] += 1
    fn = function(module, owner.SYMBOL, 3)
    for bit in range(64):
        for i in range(3):
            arguments = [v for size in SIZES for v in (None, size)]
            arguments[2 * i + 1] ^= 1 << bit
            require(fn(*arguments) == MASK - 21, "invalid shape passed")
            counts["invalid"] += 1
    return dict(status="PASS", cases=counts, total=sum(counts.values()), object_sha256=info["object_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--anon-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(suite(args.anon_compiler, Path(tmp)), sort_keys=True))
