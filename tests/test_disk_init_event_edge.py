#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise EPOLLET wakeup matching on scalar and scatter/gather counter I/O."""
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
import test_disk_init_event_pwait as parent
from test_disk_init_credential_guest import check
from build_disk_init_event_edge import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
ONE, EDGE, CONSUMED = 1 << 30, 1 << 31, 1 << 32
READ, WRITE, READV, WRITEV = 0, 1, 19, 20
WAITS = ep.WAIT, parent.PWAIT, parent.PWAIT2
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
selector_checks, abi_checks = parent.selector_checks, parent.abi_checks


def arm(ns, interest, *, linux=None):
    page = bytearray(frames.PAGE)
    ctx = bytearray(ns.ctx)
    flags = EDGE | interest
    data = ep.COOKIE + flags
    struct.pack_into("<IQ", page, 3, flags, data)
    require(ep.registered(ctx)[0], "active epoll watch")
    struct.pack_into("<QQ", ctx, ep.POLL_DATA + 16, flags, data)
    args = TAG | 1, TAG | ep.MODIFY, TAG, BASE + 3
    if linux:
        libc, epfd, fd = linux
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, ep.CTL, epfd, ep.MODIFY, fd, C.addressof(buf) + 3)
        require(not got and buf.raw == page, f"Linux epoll MOD {flags} got {got}")
    sem.frame_check(ns, ep.CTL, args, page, page, ctx, 0)


def wait(ns, nr, *, fault=False, linux=None):
    page = bytearray(frames.PAGE)
    struct.pack_into("<qq", page, 233, 0, 0)
    ctx, expected = bytearray(ns.ctx), page.copy()
    _, flags, data = ep.registered(ctx)
    ready, _ = ep.ready(ctx)
    if flags & CONSUMED or not ready:
        rc = 0
    elif fault:
        rc = -14
    else:
        rc = 1
        struct.pack_into("<IQ", expected, 101, ready, data)
        state = EDGE | ONE if flags & ONE else flags | CONSUMED
        struct.pack_into("<Q", ctx, ep.POLL_DATA + 16, state)
    fourth = BASE + 233 if nr == parent.PWAIT2 else 0
    args = TAG | 1, 0 if fault else BASE + 101, TAG | 1, fourth, 0, 8
    if linux:
        libc, epfd, _ = linux
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf)
        got = sem.syscall(libc, nr, epfd, 0 if fault else address + 101, 1,
                          address + 233 if fourth else 0, 0, 8)
        require(got == rc and buf.raw == expected, f"Linux wait {nr} {flags} got {got} expected {rc}")
    parent.frame_check(ns, nr, args, page, expected, ctx, rc)


def io(ns, nr, *, value=1, fault=False, linux=None):
    vector = nr in (READV, WRITEV)
    write = nr in (WRITE, WRITEV)
    page = bytearray(frames.PAGE)
    struct.pack_into("<Q", page, 301, value)
    address = 0 if fault else BASE + 301
    if vector:
        struct.pack_into("<QQ", page, 17, address, 8)
    args = TAG, BASE + 17 if vector else address, 1 if vector else 8, 0
    ctx, expected = bytearray(ns.ctx), page.copy()
    count, = struct.unpack_from("<Q", ctx, ep.COUNTER)
    if write and fault:
        rc = -14
    elif write and value == MASK:
        rc = -22
    elif (write and count + value >= MASK) or (not write and not count):
        rc = -11
    else:
        rc = -14 if fault else 8
        if not write and not fault:
            struct.pack_into("<Q", expected, 301, count)
        struct.pack_into("<Q", ctx, ep.COUNTER, count + value if write else 0)
        _, flags, _ = ep.registered(ctx)
        if flags & (ep.IN if write else ep.OUT):
            struct.pack_into("<Q", ctx, ep.POLL_DATA + 16, flags & LOW)
    if linux:
        libc, _, fd = linux
        buf = C.create_string_buffer(bytes(page), len(page))
        base = 0 if fault else C.addressof(buf) + 301
        vec = (C.c_uint64 * 2)(base, 8)
        got = sem.syscall(libc, nr, fd, C.addressof(vec) if vector else base, args[2])
        require(got == rc and buf.raw == expected, f"Linux I/O {nr} {value} got {got} expected {rc}")
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)


def exercise(ns, mask, nr, writer, reader, linux=None):
    active = parent.install(ns, 0, linux=linux)
    try:
        arm(ns, mask, linux=active)
        wait(ns, nr, linux=active)
        wait(ns, nr, linux=active)
        io(ns, writer, value=1, linux=active)
        wait(ns, nr, fault=True, linux=active)
        wait(ns, nr, linux=active)
        wait(ns, nr, linux=active)
        io(ns, writer, value=MASK, linux=active)
        wait(ns, nr, linux=active)
        io(ns, writer, value=0, linux=active)
        wait(ns, nr, linux=active)
        io(ns, writer, value=2, linux=active)
        wait(ns, nr, linux=active)
        io(ns, reader, fault=True, linux=active)
        wait(ns, nr, linux=active)
        io(ns, writer, value=MASK - 1, linux=active)
        wait(ns, nr, linux=active)
        io(ns, writer, value=1, linux=active)
        wait(ns, nr, linux=active)
        arm(ns, mask, linux=active)
        wait(ns, nr, linux=active)
        io(ns, reader, linux=active)
        wait(ns, nr, linux=active)
        wait(ns, nr, linux=active)
    finally:
        if active:
            os.close(active[1])
            os.close(active[2])


def host_checks(path):
    ns = create.sx.namespace(path)
    for mask, nr, writer, reader in itertools.product(
            (*range(32), ONE, ONE | 1, ONE | 4, ONE | 5), WAITS, (WRITE, WRITEV), (READ, READV)):
        exercise(ns, mask, nr, writer, reader)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for mask, nr, (writer, reader) in itertools.product(
            (0, ep.IN, ep.OUT, 5, ONE | 5), WAITS, ((WRITE, READ), (WRITEV, READV))):
        exercise(ns, mask, nr, writer, reader, linux=libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for at, value in ((233, 0), (241, 0), (271, EDGE | ep.IN), (275, ep.COOKIE),
                      (299, EDGE | 5), (303, ep.COOKIE + 2), (341, BASE + 27),
                      (349, 8), (381, BASE + 403), (389, 8)):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)
    for at, mask, data in ((101, ep.IN, ep.COOKIE), (121, ep.IN, ep.COOKIE),
                           (141, 5, ep.COOKIE + 2), (161, ep.OUT, ep.COOKIE + 2),
                           (181, 5, ep.COOKIE + 2)):
        struct.pack_into("<IQ", page, at, mask, data)
    struct.pack_into("<Q", page, 403, 14)
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (event.EVENT2, (0, event.NONBLOCK), 0), (ep.CREATE1, (0,), 1),
        (ep.CTL, (1, ep.ADD, 0, BASE + 271), 0), (ep.WAIT, (1, BASE + 101, 1, 0), 0),
        (WRITE, (0, BASE + 27, 8), 8), (ep.WAIT, (1, 0, 1, 0), -14),
        (parent.PWAIT, (1, BASE + 101, 1, 0, 0, 8), 1),
        (ep.WAIT, (1, BASE + 205, 1, 0), 0), (WRITEV, (0, BASE + 341, 1), 8),
        (ep.WAIT, (1, BASE + 121, 1, 0), 1), (ep.WAIT, (1, BASE + 205, 1, 0), 0),
        (ep.CTL, (1, ep.MODIFY, 0, BASE + 299), 0),
        (parent.PWAIT2, (1, BASE + 141, 1, BASE + 233, 0, 8), 1),
        (ep.WAIT, (1, BASE + 205, 1, 0), 0), (READV, (0, BASE + 381, 1), 8),
        (ep.WAIT, (1, BASE + 161, 1, 0), 1), (ep.WAIT, (1, BASE + 205, 1, 0), 0),
        (32, (0,), 2), (3, (0,), 0), (WRITE, (2, BASE + 27, 8), 8),
        (ep.WAIT, (1, BASE + 181, 1, 0), 1), (ep.WAIT, (1, BASE + 205, 1, 0), 0),
        (436, (0, 2, 0), 0),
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
    (output / "event_edge-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

