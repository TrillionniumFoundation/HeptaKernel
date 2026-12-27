#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check immediate poll and ppoll on mixed anonymous file descriptors."""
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
import test_disk_init_event_edge as edge
from test_disk_init_credential_guest import check
from build_disk_init_event_pollfd import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
POLL, PPOLL = 7, 271
BAD = (1 << 31) - 1
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
selector_checks, abi_checks = parent.selector_checks, parent.abi_checks


def result(ctx, fd, flags):
    if fd < 0:
        return 0
    if fd == 0:
        count, = struct.unpack_from("<Q", ctx, ep.COUNTER)
        available = (ep.IN if count else 0) | (ep.OUT if count < MASK - 1 else 0)
        return available & flags
    if fd == 1:
        _, bits, _ = ep.registered(ctx)
        available, _ = ep.ready(ctx)
        return (65 & flags) if available and not bits & edge.CONSUMED else 0
    return 32


def poll(ns, nr, entries, *, ptr=BASE + 301, ms=0, ts=BASE + 81, spec=(0, 0), mask=0,
         size=8, linux=None):
    page = bytearray(frames.PAGE)
    precise = nr == PPOLL
    length = 8 * len(entries)
    fits = parent.mapped(ptr, length)
    if precise and parent.mapped(ts, 16):
        struct.pack_into("<qq", page, ts - BASE, *spec)
    if precise and parent.mapped(mask, 8):
        struct.pack_into("<Q", page, mask - BASE, 0x200)
    if fits:
        for i, (fd, flags) in enumerate(entries):
            struct.pack_into("<iHH", page, ptr - BASE + i * 8, fd, flags, 0xface)
    expected = page.copy()
    if precise and ts and not parent.mapped(ts, 16):
        rc = -14
    elif precise and ts and (spec[0] < 0 or not 0 <= spec[1] < 10**9):
        rc = -22
    elif (precise and (not ts or any(spec))) or (not precise and ms):
        rc = -95
    elif precise and mask and size != 8:
        rc = -22
    elif precise and mask and not parent.mapped(mask, 8):
        rc = -14
    elif len(entries) > 8:
        rc = -22
    elif entries and not fits:
        rc = -14
    else:
        rc = 0
        for i, (fd, flags) in enumerate(entries):
            ready = result(ns.ctx, fd, flags)
            struct.pack_into("<H", expected, ptr - BASE + i * 8 + 6, ready)
            rc += int(ready != 0)
    args = ptr, TAG | len(entries), ts if precise else TAG | ms, mask, size
    if linux:
        libc, epfd, fd = linux
        require(rc != -95 and len(entries) <= 8 and (not entries or fits), "Linux poll scope")
        mapped = {0: fd, 1: epfd, -1: -1, BAD: BAD}
        raw, target = page.copy(), expected.copy()
        for i, (number, _) in enumerate(entries):
            for buf in (raw, target):
                struct.pack_into("<i", buf, ptr - BASE + i * 8, mapped[number])
        copy = C.create_string_buffer(bytes(raw), len(raw))

        def address(value, width):
            if value in (0, 1):
                return value
            require(parent.mapped(value, width), "Linux poll span")
            return C.addressof(copy) + value - BASE

        got = sem.syscall(libc, nr, address(ptr, length), args[1],
                          address(ts, 16) if precise else TAG | ms, address(mask, 8), size)
        require(got == rc and copy.raw == target, f"Linux poll {nr} {entries} got {got} expected {rc}")
    sem.frame_check(ns, nr, args, page, expected, bytearray(ns.ctx), rc)


def entries(flags):
    return ((0, flags), (1, flags), (-1, flags), (BAD, 0), (0, ep.OUT), (1, ep.IN))


def host_checks(path):
    ns = create.sx.namespace(path)
    parent.install(ns, 1)
    for offset in range(4097):
        poll(ns, POLL, entries(325), ptr=BASE + offset)
    for value, nr, flags in itertools.product((0, 1, MASK - 1), (POLL, PPOLL),
                                              (*range(256), 325, 65535)):
        struct.pack_into("<Q", ns.ctx, ep.COUNTER, value)
        poll(ns, nr, entries(flags), mask=BASE + 103)
    for count, ptr in itertools.product(range(10), (0, BASE + 301, BASE + 4088, MASK)):
        poll(ns, PPOLL, ((0, ep.IN),) * count, ptr=ptr)
    for ts, spec, mask, size in itertools.product(
            (0, 1, BASE + 101, MASK), ((0, 0), (0, -1), (0, 10**9), (1, 0)),
            (0, 1, BASE + 4088), (0, 8, TAG | 8)):
        poll(ns, PPOLL, entries(325), ts=ts, spec=spec, mask=mask, size=size)
    for timeout in (1, LOW):
        poll(ns, POLL, entries(325), ms=timeout)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for value in (0, 1, MASK - 1):
        active = parent.install(ns, int(value == 1), linux=libc)
        _, epfd, fd = active
        try:
            if value > 1:
                event.io(ns, event.WRITE, value=value, linux=(libc, fd))
            for nr, flags, ptr in itertools.product((POLL, PPOLL), (0, 1, 4, 5, 64, 325, 65535),
                                                   (BASE + 301, BASE + 4048)):
                poll(ns, nr, entries(flags), ptr=ptr, mask=BASE + 103, linux=active)
            for mask, size in itertools.product((0, 1, BASE + 103), (0, 8, TAG | 8)):
                poll(ns, PPOLL, entries(325), mask=mask, size=size, linux=active)
            poll(ns, PPOLL, entries(1), ts=1, mask=1, size=0, linux=active)
            poll(ns, PPOLL, entries(1), spec=(-1, 0), linux=active)
            poll(ns, POLL, (), ptr=0, linux=active)
            for mode in (ep.IN, edge.ONE | 5):
                edge.arm(ns, mode, linux=active)
                poll(ns, POLL, entries(325), linux=active)
                poll(ns, PPOLL, entries(325), linux=active)
                edge.wait(ns, ep.WAIT, linux=active)
                poll(ns, POLL, entries(325), linux=active)
        finally:
            os.close(epfd)
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()

    def word(at, value):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)

    for at, value in ((131, edge.EDGE | 1), (135, ep.COOKIE), (211, 0), (219, 0), (239, 0x200)):
        word(at, value)
    for pos, event_flags, epoll_flags in ((301, 4, 0), (401, 5, 65), (501, 5, 65),
                                          (601, 5, 0), (701, 4, 0)):
        for i, (fd, ready) in enumerate(((0, event_flags), (1, epoll_flags), (-1, 0), (BAD, 32))):
            start = pos + i * 8
            word(start, (fd & LOW) | (325 << 32) | (0xface << 48))
            struct.pack_into("<H", page, start + 6, ready)
    struct.pack_into("<IQ", page, 101, ep.IN, ep.COOKIE)
    struct.pack_into("<Q", page, 801, 7)
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (event.EVENT2, (0, event.NONBLOCK), 0), (ep.CREATE1, (0,), 1),
        (ep.CTL, (1, ep.ADD, 0, BASE + 131), 0),
        (POLL, (0, 0, 0), 0), (POLL, (0, 9, 0), -22), (POLL, (0, 1, 0), -14),
        (PPOLL, (0, 1, 1, MASK, 0), -14), (PPOLL, (0, 1, BASE + 211, MASK, 0), -22),
        (POLL | TAG, (BASE + 301, TAG | 4, TAG), 2), (1, (0, BASE + 27, 8), 8),
        (PPOLL, (BASE + 401, 4, BASE + 211, BASE + 239, 8), 3),
        (POLL, (BASE + 501, 4, 0), 3), (ep.WAIT, (1, BASE + 101, 1, 0), 1),
        (PPOLL, (BASE + 601, 4, BASE + 211, 0, MASK), 2), (0, (0, BASE + 801, 8), 8),
        (POLL, (BASE + 701, 4, 0), 2), (436, (0, 1, 0), 0),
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
    (output / "event_pollfd-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

