#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify disarmed timerfd interval exchange, status and descriptor sharing."""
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
import test_disk_init_event_poll as ep
import test_disk_init_event_pwait as epwait
import test_disk_init_event_pollfd as parent
from test_disk_init_credential_guest import check
from build_disk_init_timerfd import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CREATE, SET, GET = 283, 286, 287
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
STATUS, MARKER = event.STATUS, event.MARKER + 3
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, CREATE, SET, GET}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def allocate(ns, clock, flags, slot=0, *, full=False, linux=None):
    memfd.prepare(ns, slot, free=() if full else (slot,))
    ns.ctx[STATUS:STATUS + 64] = bytes(64)
    page = bytearray(frames.PAGE)
    ctx = bytearray(ns.ctx)
    args = TAG | clock, TAG | flags, MASK, MASK
    if flags & ~(CLOEXEC | NONBLOCK) or clock not in (0, 1, 7, 8, 9):
        rc = -22
    elif clock in (8, 9):
        rc = -1
    else:
        rc = -28 if full else 0
    if not rc:
        inode = slot + 1
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph, 1, 1, 3, 0)
        struct.pack_into("<2Q", ctx, graph + 256, 1, int(bool(flags & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384, 1, inode, 0, 3, 0, 1)
        base = event.data_at(inode) - 16
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<2Q4096x", ctx, base, generation + 1, 0)
        struct.pack_into("<Q", ctx, base + 40, clock)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER)
        struct.pack_into("<Q", ctx, STATUS, flags & NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    if linux:
        actual = sem.syscall(linux, CREATE, *args[:2])
        require((actual == rc < 0) or (rc == 0 and actual >= 0), "Linux timerfd allocation")
    sem.frame_check(ns, CREATE, args, page, page, ctx, rc)
    return actual if linux else rc


def control(ns, nr, *, inode=1, fd=0, flags=0, spec=(0, 0, 0, 0), new=BASE + 3,
            output=BASE + 107, linux=None):
    page = bytearray(frames.PAGE)
    if epwait.mapped(new, 32):
        struct.pack_into("<4q", page, new - BASE, *spec)
    expected, ctx = page.copy(), bytearray(ns.ctx)
    at = event.data_at(inode)
    interval = struct.unpack_from("<QQ", ctx, at + 8)
    is_set = nr == SET
    valid = all(spec[i] >= 0 for i in (0, 2)) and all(0 <= spec[i] < 10**9 for i in (1, 3))
    if is_set and not epwait.mapped(new, 32):
        rc = -14
    elif is_set and (flags > 3 or not valid):
        rc = -22
    elif fd:
        rc = -9
    elif struct.unpack_from("<Q", ctx, memfd.STATE + (inode - 1) * 8)[0] != MARKER:
        rc = -22
    elif is_set and (any(spec[2:]) or spec[0] > 9223372035):
        rc = -95
    else:
        if is_set:
            struct.pack_into("<QQ", ctx, at + 8, *spec[:2])
            struct.pack_into("<Q", ctx, at + 32, flags)
        if is_set and not output:
            rc = 0
        elif not epwait.mapped(output, 32):
            rc = -14
        else:
            struct.pack_into("<4Q", expected, output - BASE, *interval, 0, 0)
            rc = 0
    args = TAG | fd, TAG | flags if is_set else output, new, output
    if linux:
        libc, real = linux
        require(not fd and rc != -95, "Linux timerfd control scope")
        buf = C.create_string_buffer(bytes(page), len(page))

        def addr(value):
            if value in (0, 1):
                return value
            require(epwait.mapped(value, 32), "Linux timerfd span")
            return C.addressof(buf) + value - BASE

        got = sem.syscall(libc, nr, real, TAG | flags if is_set else addr(output),
                          addr(new), addr(output))
        require(got == rc and buf.raw == expected, f"Linux timerfd {nr} {spec} got {got} expected {rc}")
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)


def io(ns, nr, *, count=8, linux=None):
    page = bytearray(frames.PAGE)
    args = TAG, BASE + 3, count, 0
    nb, = struct.unpack_from("<Q", ns.ctx, STATUS)
    rc = -22 if count < 8 or nr == 1 else -11 if nb & NONBLOCK else -95
    if linux:
        libc, fd = linux
        require(rc != -95, "Linux read scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, nr, fd, C.addressof(buf) + 3, count)
        require(got == rc and buf.raw == page, f"Linux timerfd I/O {nr} {count} got {got}")
    sem.frame_check(ns, nr, args, page, page, bytearray(ns.ctx), rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    for clock, flags, slot in itertools.product(
            (*range(12), LOW), (0, 1, NONBLOCK, CLOEXEC, NONBLOCK | CLOEXEC, LOW), (0, 1)):
        allocate(ns, clock, flags, slot)
        if clock in (0, 1, 7) and not flags & ~(NONBLOCK | CLOEXEC):
            control(ns, SET, inode=slot + 1, flags=3, spec=(12, 9, 0, 0))
            control(ns, GET, inode=slot + 1)
            io(ns, 0)
            io(ns, 1)
    allocate(ns, 1, 0, full=True)
    event.allocate(ns, event.EVENT2, 1, NONBLOCK)
    control(ns, GET)
    control(ns, SET)
    allocate(ns, 1, NONBLOCK)
    for offset in range(4097):
        control(ns, SET, new=BASE + offset, spec=(offset, offset, 0, 0), flags=offset % 4)
        control(ns, GET, output=BASE + offset)
    for spec, fd, flags, addr in itertools.product(
            ((-1, 0, 0, 0), (0, -1, 0, 0), (1, 10**9, 0, 0), (0, 0, -1, 0),
             (0, 0, 0, 10**9), (1, 0, 0, 1), (9223372036, 0, 0, 0), (123, 4, 0, 0)),
            (0, 1, LOW), (0, 3, 4, LOW), (0, BASE + 3, BASE + 5, BASE + 4064, MASK)):
        control(ns, SET, spec=spec, fd=fd, flags=flags, output=addr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for clock, flags in ((2, 0), (LOW, 0), (0, 1), (1, LOW)):
        allocate(ns, clock, flags, linux=libc)
    for clock, flags in itertools.product((0, 1, 7), (NONBLOCK, NONBLOCK | CLOEXEC)):
        fd = allocate(ns, clock, flags, linux=libc)
        try:
            active = libc, fd
            event.check_flags(ns, flags, active)
            control(ns, GET, linux=active)
            for bits, output in itertools.product((0, 1, 2, 3), (0, 1, BASE + 3, BASE + 5, BASE + 4064)):
                control(ns, SET, flags=bits, spec=(bits, 999999999, 0, 0), output=output, linux=active)
                control(ns, GET, linux=active)
            for spec in ((-1, 0, 0, 0), (0, -1, 0, 0), (10, 0, -1, 0), (0, 0, 0, 10**9)):
                control(ns, SET, spec=spec, linux=active)
            control(ns, SET, flags=4, linux=active)
            control(ns, SET, new=0, linux=active)
            control(ns, GET, output=0, linux=active)
            for count in (0, 7, 8, 16):
                io(ns, 0, count=count, linux=active)
            io(ns, 1, linux=active)
        finally:
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for at, value in ((101, 7), (109, 43), (117, 0), (125, 0),
                      (141, 0), (149, 0), (157, 1), (165, 0),
                      (181, 0), (189, 0), (197, 0), (205, 0), (501, 325 << 32)):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)
    for at in (251, 451):
        struct.pack_into("<4Q", page, at, 0, 0, 0, 0)
    for at in (301, 351, 401):
        struct.pack_into("<4Q", page, at, 7, 43, 0, 0)
    calls = [
        (CREATE, (2, 0), -22), (CREATE, (0, 1), -22), (CREATE, (8, 0), -1),
        (CREATE, (1, 0), -28), (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (CREATE | TAG, (TAG | 1, TAG | NONBLOCK | CLOEXEC), 0),
        (72, (0, 1, 0), 1), (72, (0, 3, 0), NONBLOCK | 2), (0, (0, BASE + 601, 8), -11),
        (1, (0, BASE + 27, 8), -22), (parent.POLL, (BASE + 501, 1, 0), 0),
        (SET, (0, 0, 0, 0), -14), (SET, (0, 3, BASE + 101, BASE + 251), 0),
        (GET, (0, BASE + 301), 0), (SET, (0, 4, BASE + 181, 0), -22),
        (SET, (0, 0, BASE + 141, 0), -95), (32, (0,), 1), (3, (0,), 0),
        (GET, (0, BASE + 451), -9), (GET, (1, BASE + 351), 0),
        (SET, (1, 0, BASE + 181, BASE + 401), 0),
        (GET, (1, BASE + 451), 0), (3, (1,), 0),
        (CREATE, (7, NONBLOCK), 0), (ep.CREATE1, (0,), 1),
        (ep.CTL, (1, ep.ADD, 0, BASE + 71), 0),
        (ep.WAIT, (1, BASE + 701, 1, 0), 0), (436, (0, 1, 0), 0),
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
    (output / "timerfd-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

