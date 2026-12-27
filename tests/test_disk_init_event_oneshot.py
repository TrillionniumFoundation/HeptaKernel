#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check delivered events, failed copies, disarming and rearming."""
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
from build_disk_init_event_oneshot import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
ONE = 1 << 30
WAITS = ep.WAIT, parent.PWAIT, parent.PWAIT2
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
selector_checks, abi_checks = parent.selector_checks, parent.abi_checks


def ctl(ns, op, flags, data=ep.COOKIE, *, linux=None):
    page = bytearray(frames.PAGE)
    ctx = bytearray(ns.ctx)
    struct.pack_into("<IQ", page, 3, flags, data)
    rc = ep.apply(ctx, op, 0, flags & ~ONE, data, BASE + 3, 1)
    if not rc and op != ep.DELETE:
        struct.pack_into("<Q", ctx, ep.POLL_DATA + 16, flags)
    args = TAG | 1, TAG | op, TAG, BASE + 3
    if linux:
        libc, real, eventfd = linux
        require(rc != -95, "Linux control scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, ep.CTL, real, op, eventfd, C.addressof(buf) + 3)
        require(got == rc and buf.raw == page, f"Linux epoll_ctl {op} {flags} got {got} expected {rc}")
    sem.frame_check(ns, ep.CTL, args, page, page, ctx, rc)


def wait(ns, nr, *, ptr=BASE + 101, linux=None):
    page = bytearray(frames.PAGE)
    struct.pack_into("<qq", page, 233, 0, 0)
    ctx, expected = bytearray(ns.ctx), page.copy()
    _, flags, _ = ep.registered(ctx)
    selected, data = ep.ready(ctx)
    if not selected:
        rc = 0
    elif not parent.mapped(ptr, 12):
        rc = -14
    else:
        rc = 1
        struct.pack_into("<IQ", expected, ptr - BASE, selected, data)
        if flags & ONE:
            struct.pack_into("<Q", ctx, ep.POLL_DATA + 16, ONE)
    args = TAG | 1, ptr, TAG | 1, BASE + 233 if nr == parent.PWAIT2 else TAG, 0, 8
    if linux:
        libc, real, _ = linux
        require(not ptr or parent.mapped(ptr, 12), "Linux wait scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf)
        got = sem.syscall(libc, nr, real, address + ptr - BASE if ptr else 0, 1,
                          address + 233 if nr == parent.PWAIT2 else 0, 0, 8)
        require(got == rc and buf.raw == expected, f"Linux wait {nr} {ptr} got {got} expected {rc}")
    parent.frame_check(ns, nr, args, page, expected, ctx, rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    parent.install(ns, 1)
    for offset in range(4097):
        ctl(ns, ep.MODIFY, ONE | ep.IN, MASK - offset)
        wait(ns, WAITS[offset % 3], ptr=BASE + offset)
        wait(ns, WAITS[(offset + 1) % 3])
    for value, mask, nr in itertools.product((0, 1, MASK - 1),
                                             (*range(32), 32, 1 << 15, 1 << 16, LOW), WAITS):
        struct.pack_into("<Q", ns.ctx, ep.COUNTER, value)
        ctl(ns, ep.MODIFY, ONE | mask, ep.COOKIE + mask)
        wait(ns, nr)
        wait(ns, nr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for value in (0, 1):
        active = parent.install(ns, value, linux=libc)
        _, epfd, fd = active
        try:
            ctl(ns, ep.DELETE, 0, linux=active)
            ctl(ns, ep.ADD, ONE | ep.IN, linux=active)
            for mask, nr in itertools.product((0, ep.IN, ep.OUT, 5, 31), WAITS):
                ctl(ns, ep.MODIFY, ONE | mask, ep.COOKIE + mask, linux=active)
                wait(ns, nr, ptr=0, linux=active)
                wait(ns, nr, ptr=BASE + 4084, linux=active)
                wait(ns, nr, linux=active)
                ctl(ns, ep.ADD, ONE | mask, linux=active)
            ctl(ns, ep.MODIFY, ep.OUT, linux=active)
            wait(ns, ep.WAIT, linux=active)
            wait(ns, ep.WAIT, linux=active)
        finally:
            os.close(epfd)
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for at, value in ((233, 0), (241, 0), (271, ONE | ep.IN), (275, ep.COOKIE),
                      (299, ONE | 5), (303, ep.COOKIE + 2)):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)
    for at, mask, data in ((101, ep.IN, ep.COOKIE), (121, 5, ep.COOKIE + 2),
                           (141, 5, ep.COOKIE + 1), (161, 5, ep.COOKIE + 1)):
        struct.pack_into("<IQ", page, at, mask, data)
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (event.EVENT2, (0, event.NONBLOCK), 0), (ep.CREATE1, (0,), 1),
        (ep.CTL, (1, ep.ADD, 0, BASE + 271), 0), (ep.WAIT, (1, BASE + 101, 1, 0), 0),
        (1, (0, BASE + 27, 8), 8), (ep.WAIT, (1, 0, 1, 0), -14),
        (parent.PWAIT, (1, BASE + 101, 1, 0, 0, 8), 1),
        (ep.WAIT, (1, BASE + 181, 1, 0), 0), (1, (0, BASE + 27, 8), 8),
        (ep.WAIT, (1, BASE + 181, 1, 0), 0),
        (ep.CTL, (1, ep.ADD, 0, BASE + 271), -17),
        (ep.CTL, (1, ep.MODIFY, 0, BASE + 299), 0),
        (parent.PWAIT2, (1, BASE + 121, 1, BASE + 233, 0, 8), 1),
        (ep.WAIT, (1, BASE + 181, 1, 0), 0),
        (ep.CTL, (1, ep.MODIFY, 0, BASE + 71), 0),
        (ep.WAIT, (1, BASE + 141, 1, 0), 1), (ep.WAIT, (1, BASE + 161, 1, 0), 1),
        (ep.CTL, (1, ep.DELETE, 0, 0), 0), (ep.WAIT, (1, BASE + 181, 1, 0), 0),
        (436, (0, 1, 0), 0),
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
    (output / "event_oneshot-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

