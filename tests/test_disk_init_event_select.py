#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify event-aware select and pselect6 on x86-64 descriptor sets."""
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
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_counter as event
import test_disk_init_event_poll as ep
import test_disk_init_event_pwait as epwait
import test_disk_init_event_edge as edge
import test_disk_init_signalfd as parent
from test_disk_init_credential_guest import check
from build_disk_init_event_select import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SELECT, PSELECT = 23, 270
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
selector_checks, abi_checks = parent.selector_checks, parent.abi_checks


def ready(ctx):
    value, = struct.unpack_from("<Q", ctx, ep.COUNTER)
    pending, _ = ep.ready(ctx)
    _, flags, _ = ep.registered(ctx)
    readable = int(value > 0) | (2 if pending and not flags & edge.CONSUMED else 0)
    writable = int(value < MASK - 1)
    return readable, writable


def select(ns, nr, *, count=2, bits=(3, 3, 3), sets=(BASE + 31, BASE + 53, BASE + 73),
           timeout=BASE + 119, spec=(0, 0), packed=0, mask=BASE + 181, size=8, linux=None):
    precise = nr == PSELECT
    page = bytearray(frames.PAGE)
    if epwait.mapped(timeout, 16):
        struct.pack_into("<qq", page, timeout - BASE, *spec)
    if precise and epwait.mapped(packed, 16):
        struct.pack_into("<QQ", page, packed - BASE, mask, size)
        if epwait.mapped(mask, 8):
            struct.pack_into("<Q", page, mask - BASE, 0x200)
    for ptr, value in zip(sets, bits, strict=True):
        if epwait.mapped(ptr, 8):
            struct.pack_into("<Q", page, ptr - BASE, value)
    expected = page.copy()
    if precise and packed and not epwait.mapped(packed, 16):
        rc = -14
    elif timeout and not epwait.mapped(timeout, 16):
        rc = -14
    elif timeout and (min(spec) < 0 or (precise and spec[1] >= 10**9)):
        rc = -22
    elif timeout and any(spec):
        rc = -95
    elif precise and packed and mask and size != 8:
        rc = -22
    elif precise and packed and mask and not epwait.mapped(mask, 8):
        rc = -14
    elif count >= 1 << 31:
        rc = -22
    elif count > 64:
        rc = -95
    elif not count:
        rc = 0 if timeout else -95
    elif any(ptr and not epwait.mapped(ptr, 8) for ptr in sets):
        rc = -14
    else:
        limit = (1 << count) - 1
        r, w, x = (struct.unpack_from("<Q", page, ptr - BASE)[0] & limit if ptr else 0
                   for ptr in sets)
        if (r | w | x) & ~3:
            rc = -9
        else:
            readable, writable = ready(ns.ctx)
            result = r & readable, w & writable, 0
            rc = sum(entry.bit_count() for entry in result)
            if not timeout and not rc:
                rc = -95
            else:
                for ptr, answer in zip(sets, result, strict=True):
                    if ptr:
                        struct.pack_into("<Q", expected, ptr - BASE, answer)
    args = TAG | count, *sets, timeout, packed
    if linux:
        libc, epfd, fd = linux
        require(count == 2 and rc >= 0 and max(fd, epfd) < 64 and timeout,
                "Linux immediate select scope")
        mapped = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(mapped)

        def translate(ptr, length):
            if not ptr:
                return 0
            require(epwait.mapped(ptr, length), "Linux select span")
            return address + ptr - BASE

        target = expected.copy()

        def descriptors(word):
            return ((word & 1) << fd) | (((word >> 1) & 1) << epfd)

        for ptr, value, answer in zip(sets, bits, result, strict=True):
            if ptr:
                struct.pack_into("<Q", mapped, ptr - BASE, descriptors(value))
                struct.pack_into("<Q", target, ptr - BASE, descriptors(answer))
        if precise and packed:
            for buf in (mapped, target):
                struct.pack_into("<Q", buf, packed - BASE, translate(mask, 8))
        got = sem.syscall(libc, nr, max(fd, epfd) + 1, *(translate(ptr, 8) for ptr in sets),
                          translate(timeout, 16), translate(packed, 16))
        require(got == rc and mapped.raw == target, f"Linux select {nr} {bits} got {got} expected {rc}")
    epwait.frame_check(ns, nr, args, page, expected, bytearray(ns.ctx), rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    epwait.install(ns, 1)
    for offset in range(4097):
        select(ns, SELECT, sets=(BASE + offset, 0, 0), timeout=0)
    for count, bits, nr in itertools.product(
            (0, 1, 2, 3, 8, 9, 63, 64, 65, LOW), itertools.product((0, 1, 2, 3, MASK), repeat=3),
            (SELECT, PSELECT)):
        select(ns, nr, count=count, bits=bits)
    for packed, mask, size, duration in itertools.product(
            (0, 1, BASE + 249, BASE + 4080), (0, 1, BASE + 181), (0, 8, TAG | 8),
            ((0, 0), (-1, 0), (0, -1), (1, 0), (0, 10**9))):
        select(ns, PSELECT, packed=packed, mask=mask, size=size, spec=duration)
    for ptr in (0, BASE + 101, BASE + 4088, MASK):
        select(ns, PSELECT, timeout=ptr)
        select(ns, SELECT, sets=(ptr, ptr, ptr))
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for value in (0, 1, MASK - 1):
        active = epwait.install(ns, int(value == 1), linux=libc)
        _, epfd, fd = active
        try:
            if value > 1:
                event.io(ns, event.WRITE, value=value, linux=(libc, fd))
            for nr, bits in itertools.product((SELECT, PSELECT), itertools.product(range(4), repeat=3)):
                select(ns, nr, bits=bits, packed=BASE + 211, linux=active)
            edge.arm(ns, ep.IN | ep.OUT, linux=active)
            select(ns, PSELECT, packed=BASE + 211, linux=active)
            edge.wait(ns, ep.WAIT, linux=active)
            select(ns, SELECT, linux=active)
            select(ns, PSELECT, sets=(0, BASE + 4088, 0), linux=active)
        finally:
            os.close(epfd)
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()

    def word(at, value):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)

    for at, value in ((101, 0), (109, 0), (125, BASE + 145), (133, 8), (145, 0x200),
                      (161, edge.EDGE | ep.IN), (165, ep.COOKIE), (201, 4)):
        word(at, value)
    for start, r, w in ((301, 0, 1), (401, 3, 1), (501, 1, 1), (601, 0, 0), (701, 0, 0)):
        for i in range(3):
            word(start + i * 8, 3 if start < 600 else 1)
        struct.pack_into("<3Q", page, start, r, w, 0)
    struct.pack_into("<IQ", page, 251, ep.IN, ep.COOKIE)

    def sets(at):
        return 2, BASE + at, BASE + at + 8, BASE + at + 16, BASE + 101

    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (event.EVENT2, (0, event.NONBLOCK), 0), (ep.CREATE1, (0,), 1),
        (ep.CTL, (1, ep.ADD, 0, BASE + 161), 0),
        (SELECT, (3, BASE + 201, 0, 0, BASE + 101), -9),
        (PSELECT, (0, 0, 0, 0, 0, MASK), -14),
        (SELECT | TAG, sets(301), 1), (1, (0, BASE + 27, 8), 8),
        (PSELECT | TAG, (*sets(401), BASE + 125), 3),
        (ep.WAIT, (1, BASE + 251, 1, 0), 1), (SELECT, sets(501), 2),
        (436, (0, 1, 0), 0), (parent.NEW, (LOW, BASE + 145, 8, event.NONBLOCK), 0),
        (PSELECT, (*sets(601), 0), 0), (3, (0,), 0),
        (parent.parent.CREATE, (1, event.NONBLOCK), 0), (SELECT, sets(701), 0), (3, (0,), 0),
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
    (output / "event_select-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

