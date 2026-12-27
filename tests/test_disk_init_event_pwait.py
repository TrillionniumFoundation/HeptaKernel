#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check six-register epoll waits and bounded signal-mask transitions."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
import signal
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
import test_disk_init_event_poll as parent
from test_disk_init_credential_guest import check
from build_disk_init_event_pwait import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, parent.LOW
PWAIT, PWAIT2 = 281, 441
SIGSTATE = 119568
UNMASKABLE = 1 << 8 | 1 << 18
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, PWAIT, PWAIT2}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def frame_check(ns, nr, args, page, expected, ctx, rc):
    frame = frames.registers(TAG | nr, args[:3])
    frame[5] = args[3]
    frame[7], frame[6] = args[4:]
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ns.ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "epoll frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"epoll {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def install(ns, value=0, *, linux=None):
    fd = parent.prepare(ns, value, linux=linux)
    epfd = parent.allocate(ns, parent.CREATE1, 0, linux=linux)
    struct.pack_into("<3Q", ns.ctx, SIGSTATE, 0x200, 0, 0)
    active = (linux, epfd, fd) if linux else None
    parent.ctl(ns, parent.ADD, linux=active)
    return active


def mapped(ptr, length):
    return BASE <= ptr <= BASE + 4096 - length


def wait(ns, nr, *, ptr=BASE + 101, maximum=1, epfd=1, ms=0, ts=BASE + 223, spec=(0, 0),
         mask=BASE + 315, bits=0x1000, size=8, linux=None):
    page = bytearray(frames.PAGE)
    if mapped(ts, 16):
        struct.pack_into("<qq", page, ts - BASE, *spec)
    if mapped(mask, 8):
        struct.pack_into("<Q", page, mask - BASE, bits)
    ctx, expected = bytearray(ns.ctx), page.copy()
    _, shared, local = struct.unpack_from("<3Q", ctx, SIGSTATE)
    ready, data = parent.ready(ctx)
    timed = nr == PWAIT2
    immediate = (ts and spec == (0, 0)) if timed else ms == 0
    if timed and ts and not mapped(ts, 16):
        rc = -14
    elif timed and ts and not (spec[0] >= 0 and 0 <= spec[1] < 10**9):
        rc = -22
    elif mask and size != 8:
        rc = -22
    elif mask and not mapped(mask, 8):
        rc = -14
    elif mask and (shared | local) & ~(bits & ~UNMASKABLE):
        rc = -95
    elif epfd > 1:
        rc = -9
    elif epfd != 1 or not 1 <= maximum <= 178956970:
        rc = -22
    elif not ready:
        rc = 0 if immediate else -95
    elif not mapped(ptr, 12):
        rc = -14
    else:
        rc = 1
        struct.pack_into("<IQ", expected, ptr - BASE, ready, data)
    args = TAG | epfd, ptr, TAG | maximum, ts if timed else TAG | ms, mask, size
    if linux:
        libc, real, _ = linux
        require(epfd == 1 and (immediate or ready) and rc != -95, "Linux wait scope")
        buf = C.create_string_buffer(bytes(page), len(page))

        def address(value, width):
            if value in (0, 1):
                return value
            require(mapped(value, width), "unmapped Linux pointer")
            return C.addressof(buf) + value - BASE

        before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        got = sem.syscall(libc, nr, real, address(ptr, 12), TAG | maximum,
                          address(ts, 16) if timed else TAG | ms, address(mask, 8), size)
        after = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        require(got == rc and buf.raw == expected and before == after,
                f"Linux epoll wait {nr} {args} got {got} expected {rc}")
    frame_check(ns, nr, args, page, expected, ctx, rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    install(ns, 2)
    for i in range(4097):
        wait(ns, PWAIT2, ts=BASE + i, mask=0, size=MASK)
        wait(ns, PWAIT, mask=BASE + i)
    for nr, epfd, maximum, size, mask in itertools.product(
            (PWAIT, PWAIT2), (0, 1, 2, LOW), (0, 1, 178956970, 178956971, LOW),
            (0, 7, 8, 9, TAG | 8), (0, 1, BASE + 4088, MASK)):
        wait(ns, nr, epfd=epfd, maximum=maximum, size=size, mask=mask)
    for shared, local, bits in itertools.product((0, 0x200, 1 << 18),
                                                 (0, 0x800, 1 << 8), (0, 0x200, 0xa00, MASK)):
        struct.pack_into("<3Q", ns.ctx, SIGSTATE, 0xa00, shared, local)
        wait(ns, PWAIT, bits=bits)
        wait(ns, PWAIT2, bits=bits)
    for counter in (0, 1):
        install(ns, counter)
        for spec, ptr in itertools.product(((-1, 0), (0, -1), (0, 0), (0, 1), (0, 10**9),
                                            (1, 999999999), ((1 << 63) - 1, 0)),
                                           (0, BASE + 223, BASE + 315, BASE + 4084, MASK)):
            wait(ns, PWAIT2, spec=spec, ptr=ptr)
        for ms in (0, 1, LOW):
            wait(ns, PWAIT, ms=ms)
        wait(ns, PWAIT2, ts=0)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for counter in (0, 1):
        active = install(ns, counter, linux=libc)
        _, epfd, fd = active
        try:
            for nr, ptr, mask, size in itertools.product(
                    (PWAIT, PWAIT2), (0, BASE + 223, BASE + 315, BASE + 4084),
                    (0, 1, BASE + 4088), (0, 8, TAG | 8)):
                wait(ns, nr, ptr=ptr, mask=mask, size=size, bits=MASK, linux=active)
            if counter:
                for spec in ((0, -1), (-1, 0), (0, 10**9), (0, 1), (1, 999999999)):
                    wait(ns, PWAIT2, spec=spec, linux=active)
                wait(ns, PWAIT2, ts=0, linux=active)
                wait(ns, PWAIT2, ts=1, size=0, linux=active)
                wait(ns, PWAIT, ms=1, linux=active)
                wait(ns, PWAIT, ms=LOW, linux=active)
        finally:
            os.close(epfd)
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code, page = parent.setup()
    for at, value in ((223, 0), (231, 0), (241, 0), (249, 10**9),
                      (265, 0), (273, 1), (315, 0x200)):
        code.append(f"movq ${value:#x}, {BASE + at:#x}")
        struct.pack_into("<Q", page, at, value)
    for at in (101, 121, 141, 161, 181, 223, 315):
        struct.pack_into("<IQ", page, at, parent.IN, parent.COOKIE)
    struct.pack_into("<Q", page, 361, 7)
    mask = BASE + 315
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (event.EVENT2, (0, event.NONBLOCK), 0), (parent.CREATE1, (0,), 1),
        (parent.CTL, (1, parent.ADD, 0, BASE + 53), 0),
        (PWAIT, (1, BASE + 101, 1, TAG, mask, 8), 0),
        (PWAIT2, (1, BASE + 101, 1, BASE + 223, 0, MASK), 0),
        (PWAIT2, (1, BASE + 101, 1, 0, 0, 8), -95),
        (PWAIT, (1, BASE + 101, 1, 1, mask, 8), -95),
        (PWAIT2, (2, BASE + 101, 1, MASK, mask, 7), -14),
        (PWAIT2, (1, BASE + 101, 1, BASE + 241, MASK, 8), -22),
        (PWAIT, (2, BASE + 101, 1, 0, mask, TAG | 8), -22),
        (PWAIT2, (2, BASE + 101, 1, BASE + 223, MASK, 8), -14),
        (PWAIT2, (2, BASE + 101, 1, BASE + 223, mask, 8), -9),
        (1, (0, BASE + 27, 8), 8),
        (PWAIT | TAG, (TAG | 1, BASE + 101, TAG | 1, TAG, mask, 8), 1),
        (PWAIT, (1, BASE + 121, 1, LOW, 0, 9), 1),
        (PWAIT2 | TAG, (1, BASE + 141, 1, 0, mask, 8), 1),
        (PWAIT2, (1, BASE + 161, 1, BASE + 265, mask, 8), 1),
        (PWAIT2, (1, BASE + 181, 1, BASE + 223, 0, 0), 1),
        (PWAIT2, (1, BASE + 223, 1, BASE + 223, mask, 8), 1),
        (PWAIT, (1, mask, 1, 0, mask, 8), 1),
        (0, (0, BASE + 361, 8), 8), (PWAIT, (1, BASE + 101, 1, 0, 0, 8), 0),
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
    (output / "event_pwait-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

