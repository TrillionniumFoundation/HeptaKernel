#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check anonymous pipe scatter/gather ordering and all-or-nothing writes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_memfd as memfd
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_counter as event
import test_disk_init_event_pwait as epwait
import test_disk_init_pipe_pair as parent
from test_disk_init_credential_guest import check
from build_disk_init_pipe_vectors import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
READV, WRITEV = 19, 20
NONBLOCK = event.NONBLOCK
MARKER, PAGE = 0x50000000, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks, selector_checks = parent.abi_checks, parent.selector_checks


def model(ctx, slot, read, vectors, ptr, page, wrong_end):
    if wrong_end:
        return -9
    if len(vectors) > 1024:
        return -22
    if not vectors:
        return 0
    if not epwait.mapped(ptr, 16 * len(vectors)):
        return -14
    for address, size in vectors:
        if size >= 1 << 63:
            return -22
        if address >= 1 << 47 or address + size > 1 << 47:
            return -14
    total = sum(size for _, size in vectors)
    if not total:
        return 0
    head, used = parent.state(ctx, slot)
    if not read and total > PAGE:
        return -95
    if (read and not used) or (not read and used + total > PAGE):
        return -11
    amount = min(used, total) if read else total
    ends = ptr + len(vectors) * 16
    segments = []
    left = amount
    for i, (address, size) in enumerate(vectors):
        if not size:
            continue
        size = min(size, left)
        if not epwait.mapped(address, size):
            return -14
        start = ptr + (i + 1) * 16
        if read and size < left and max(address, start) < min(address + size, ends):
            return -95
        segments.extend(range(address - BASE, address - BASE + size))
        left -= size
        if left == 0:
            break
    require(len(segments) == amount, "pipe vector extent")
    at = event.data_at(slot + 1)
    for i, pos in enumerate(segments):
        if read:
            page[pos] = ctx[at + (head + i) % PAGE]
        else:
            ctx[at + (head + used + i) % PAGE] = page[pos]
    if read:
        head = (head + amount) % PAGE
        used -= amount
    else:
        used += amount
    struct.pack_into("<Q", ctx, memfd.STATE + slot * 8, MARKER + head * 8192 + used)
    return amount


def vector(ns, nr, vectors, *, slot=0, ptr=BASE + 3, wrong_end=False, linux=None):
    fd = (nr == WRITEV) ^ wrong_end
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    if epwait.mapped(ptr, len(vectors) * 16):
        for i, (address, size) in enumerate(vectors):
            struct.pack_into("<2Q", page, ptr - BASE + i * 16, address, size)
    expected = page.copy()
    rc = model(ctx, slot, nr == READV, vectors, ptr, expected, wrong_end)
    if linux:
        libc, pair = linux
        require(rc != -95, "unsupported Linux vector")
        buf = C.create_string_buffer(bytes(page), len(page))
        active = (C.c_uint64 * (2 * len(vectors)))()
        for i, (address, size) in enumerate(vectors):
            require(not address or epwait.mapped(address, size), "Linux pipe vector span")
            active[2*i] = C.addressof(buf) + address - BASE if address else 0
            active[2*i+1] = size
        raw = C.addressof(active) if ptr else 0
        got = sem.syscall(libc, nr, pair[fd], raw, len(vectors))
        require(got == rc and buf.raw == expected, f"Linux {nr} {vectors} got {got} expected {rc}")
    sem.frame_check(ns, nr, (TAG | fd, ptr, len(vectors), MASK), page, expected, ctx, rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        parent.allocate(ns, slot=slot)
        for nr in (READV, WRITEV):
            for vectors in ((), [(0, 0)] * 256, [(0, 0)] * 257, [(0, 0)] * 1025,
                            [(BASE, MASK)], [(MASK, 1)], [(1 << 47, 0)]):
                vector(ns, nr, vectors, ptr=BASE, slot=slot)
            vector(ns, nr, [(BASE, 1)], wrong_end=True, slot=slot)
        parent.io(ns, 1, PAGE - 7, slot=slot)
        parent.io(ns, 0, PAGE - 9, slot=slot)
        for a, b in itertools.product(range(8), range(10)):
            source = [(BASE + 71, a), (0, 0), (BASE + 81, b)]
            target = [(BASE + 101, b), (BASE + 103, a)]
            vector(ns, WRITEV, source, slot=slot)
            vector(ns, READV, target, slot=slot)
        for off in range(PAGE + 1):
            vector(ns, WRITEV, [(BASE + 17, 0), (0, 0)], ptr=BASE + off, slot=slot)
        for addr in range(PAGE - 4, PAGE + 2):
            vector(ns, WRITEV, [(BASE + 101, 2), (BASE + addr, 4)], slot=slot)
            vector(ns, READV, [(BASE + 103, 2), (BASE + addr, 4)], slot=slot)
        vector(ns, READV, [(BASE + 20, 1), (BASE + 81, 1)], slot=slot)
        vector(ns, READV, [(BASE + 3, 1), (BASE + 81, 1)], slot=slot)
        vector(ns, WRITEV, [(BASE, 2048), (BASE, 2048)], slot=slot)
        vector(ns, WRITEV, [(BASE, 1)], slot=slot)
        vector(ns, WRITEV, [(BASE, PAGE), (BASE, 1)], slot=slot)
        vector(ns, READV, [(BASE + 65, 4031), (BASE + 65, 65)], slot=slot)
    return {"frames": ns.calls}


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for slot in (0, 1):
        pair = parent.allocate(ns, slot=slot, linux=libc)
        active = libc, pair
        try:
            for nr in (READV, WRITEV):
                vector(ns, nr, [], ptr=0, slot=slot, linux=active)
                vector(ns, nr, [(0, 0)], slot=slot, linux=active)
                vector(ns, nr, [(0, 1)], ptr=0, slot=slot, linux=active)
                vector(ns, nr, [(BASE + 21, 1)], wrong_end=True, slot=slot, linux=active)
            for a, b in itertools.product((1, 2, 11, 127, 1033), (1, 3, 11, 255, 1441)):
                source = [(0, 0), (BASE + 123, a), (BASE + 1953, b), (0, 0)]
                target = [(BASE + 151, b), (BASE + 152, a + 2)]
                vector(ns, WRITEV, source, slot=slot, linux=active)
                vector(ns, READV, target, slot=slot, linux=active)
                vector(ns, READV, target, slot=slot, linux=active)
        finally:
            os.close(pair[1])
            os.close(pair[0])
    print(json.dumps(ns.calls))


def workload():
    code, page = parent.ep.setup()

    def word(at, value):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)

    for at, vectors in ((113, ((0, 5), (0, 0), (8, 4))), (213, ((333, 1), (337, 2))),
                        (413, ((513, 1), (517, 8))), (613, ((0, 1), (4095, 2))),
                        (713, ((729, 2), (829, 2)))):
        for i, (target, size) in enumerate(vectors):
            word(at + i * 16, BASE + target)
            word(at + i * 16 + 8, size)
    struct.pack_into("<ii", page, 101, 0, 1)
    page[333:334], page[337:339] = b"a", b"lp"
    page[513:514], page[517:522] = b"h", b"abeta"
    calls = [
        (87, (BASE,), 0), (parent.PIPE2, (BASE + 101, NONBLOCK), 0),
        (READV, (0, 0, 0), 0), (WRITEV, (1, 0, 1025), -22),
        (READV, (0, BASE + 413, 2), -11), (WRITEV, (1, BASE + 613, 2), -14),
        (WRITEV | TAG, (TAG | 1, BASE + 113, 3), 9),
        (READV, (1, BASE + 213, 2), -9), (READV, (0, BASE + 713, 2), -95),
        (READV, (0, BASE + 213, 2), 3), (3, (1,), 0),
        (READV, (0, BASE + 413, 2), 6), (READV, (0, BASE + 413, 2), 0),
        (3, (0,), 0),
    ]
    return queue.program(code, page, calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
    result["host"] = host_checks(library)
    result["selector"] = selector_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=150)
    result["linux"] = json.loads(matches)
    if qemu:
        wrapper = qemu.resolve(strict=True)
        code, expected, count = workload()

        def execute(board):
            observed = guest.boot(output, board, wrapper, code)
            item = check(observed, expected, count)
            require(guest.observe(output, board, wrapper) == observed, "saved replay differs")
            return board, item

        with ThreadPoolExecutor(max_workers=2) as pool:
            result["boards"] = dict(pool.map(execute, ("pc", "q35")))
    (output / "pipe_vectors-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))

