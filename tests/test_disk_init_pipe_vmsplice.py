#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check vmsplice delivery from a pipe into userspace."""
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
import test_disk_init_pipe_pair as pair
import test_disk_init_pipe_vectors as vector
import test_disk_init_pipe_splice as parent
from test_disk_init_credential_guest import check
from build_disk_init_pipe_vmsplice import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
VMSPLICE = 278
NONBLOCK = event.NONBLOCK
MARKER, PAGE = 0x50000000, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, VMSPLICE}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def apply(ns, vectors, *, flags=2, fd=0, slot=0, ptr=BASE + 3, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    if epwait.mapped(ptr, 16 * len(vectors)):
        for i, segment in enumerate(vectors):
            struct.pack_into("<2Q", page, ptr - BASE + 16 * i, *segment)
    expected = page.copy()
    if flags & ~15:
        rc = -22
    elif fd > 1:
        rc = -9
    elif len(vectors) > 1024:
        rc = -22
    elif vectors and not epwait.mapped(ptr, 16 * len(vectors)):
        rc = -14
    elif any(n >= 1 << 63 for p, n in vectors):
        rc = -22
    elif any(p >= 1 << 47 or p + n > 1 << 47 for p, n in vectors):
        rc = -14
    elif not sum(n for p, n in vectors):
        rc = 0
    elif fd == 1:
        rc = -95
    elif not pair.state(ctx, slot)[1]:
        rc = -11 if flags & 2 else -95
    else:
        rc = vector.model(ctx, slot, True, vectors, ptr, expected, False)
    if linux:
        libc, descriptors = linux
        require(rc != -95, "unsupported Linux vmsplice fixture")
        active = (C.c_uint64 * (2 * len(vectors)))()
        buf = C.create_string_buffer(bytes(page), len(page))
        for i, (address, size) in enumerate(vectors):
            require(not address or epwait.mapped(address, size), "Linux vmsplice extent")
            active[2*i] = C.addressof(buf) + address - BASE if address else 0
            active[2*i+1] = size
        raw = C.addressof(active) if ptr else 0
        native = descriptors[fd] if fd < 2 else -1
        got = sem.syscall(libc, VMSPLICE, native, raw, len(vectors), TAG | flags)
        require(got == rc and buf.raw == expected,
                f"Linux vmsplice {vectors!r} got {got} expected {rc}")
    sem.frame_check(ns, VMSPLICE, (TAG | fd, ptr, len(vectors), TAG | flags),
                    page, expected, ctx, rc)


def common(ns, slot, *, linux=None):
    apply(ns, [], ptr=0, slot=slot, linux=linux)
    apply(ns, [(0, 0)], fd=1, slot=slot, linux=linux)
    apply(ns, [(0, 1)], ptr=0, slot=slot, linux=linux)
    apply(ns, [(0, 0)], fd=7, slot=slot, linux=linux)
    apply(ns, [(0, 0)], fd=7, flags=16, slot=slot, linux=linux)
    apply(ns, [(BASE + 99, 1)], flags=2, slot=slot, linux=linux)
    for length, flags in itertools.product((1, 2, 7, 61, 503, 1401), (0, 1, 2, 4, 8, 15)):
        pair.io(ns, 1, length, slot=slot, seed=flags, linux=linux)
        a = length // 3
        apply(ns, [(BASE + 211, a), (0, 0), (BASE + 212, length + 3)],
              flags=flags, slot=slot, linux=linux)


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        pair.allocate(ns, slot=slot)
        common(ns, slot)
        apply(ns, [(BASE + 211, 7)], flags=0, slot=slot)
        apply(ns, [(BASE + 211, 7)], fd=1, slot=slot)
        apply(ns, [(BASE, MASK)], slot=slot)
        apply(ns, [(MASK, 1)], slot=slot)
        apply(ns, [(0, 0)] * 1025, slot=slot)
        pair.io(ns, 1, 2048, slot=slot)
        for offset in range(PAGE - 256, PAGE + 1):
            apply(ns, [(BASE + 3, 3), (BASE + offset, 11)],
                  ptr=BASE + 171, slot=slot)
        pair.io(ns, 1, 51, slot=slot)
        for offset in range(PAGE - 64, PAGE + 1):
            apply(ns, [(BASE + 77, 1), (0, 0)], ptr=BASE + offset, slot=slot)
        apply(ns, [(BASE + 21, 2), (BASE + 85, 1)], slot=slot)
    return {"frames": ns.calls}


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for slot in (0, 1):
        fds = pair.allocate(ns, slot=slot, linux=libc)
        try:
            common(ns, slot, linux=(libc, fds))
        finally:
            os.close(fds[1])
            os.close(fds[0])
    print(json.dumps(ns.calls))


def workload():
    code, page = pair.ep.setup()

    def word(at, value):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)

    for i, (target, size) in enumerate(((211, 2), (0, 0), (219, 4))):
        word(113 + i * 16, BASE + target)
        word(121 + i * 16, size)
    struct.pack_into("<ii", page, 101, 0, 1)
    page[211:213], page[219:222] = b"al", b"pha"
    calls = [
        (87, (BASE,), 0), (pair.PIPE, (BASE + 101,), 0),
        (VMSPLICE, (0, 0, 0, 0), 0), (VMSPLICE, (1, BASE + 113, 3, 0), -95),
        (VMSPLICE, (0, BASE + 113, 3, 2), -11), (pair.WRITE, (1, BASE, 5), 5),
        (VMSPLICE, (0, BASE + 113, 3, 16), -22), (VMSPLICE, (0, 0, 1, 0), -14),
        (VMSPLICE | TAG, (TAG, BASE + 113, 3, TAG | 15), 5),
        (3, (1,), 0), (VMSPLICE, (0, BASE + 113, 3, 2), 0), (3, (0,), 0),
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
    (output / "pipe_vmsplice-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

