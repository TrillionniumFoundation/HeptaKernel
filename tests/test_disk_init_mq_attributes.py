#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare POSIX queue attributes and OFD flag sharing with Linux."""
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
import test_disk_init_mq_open as parent
from test_disk_init_credential_guest import check
from build_disk_init_mq_attributes import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
ATTR = 245
OPEN, UNLINK, CREATE = parent.OPEN, parent.UNLINK, parent.CREATE
RDWR, MODE, NONBLOCK, CLOEXEC = parent.RDWR, parent.MODE, parent.NONBLOCK, parent.CLOEXEC
PAGE = 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, ATTR}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def attributes(ns, fd, limits, *, flags=None, new=BASE + 77, old=BASE + 165,
               target=None, object_id=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    if flags is None:
        new = 0
    if epwait.mapped(new, 64):
        struct.pack_into("<8Q", page, new - BASE, flags, MASK, 123, 8, 71, 72, 73, 74)
    expected = page.copy()
    if new and not epwait.mapped(new, 64):
        rc = -14
    elif new and flags not in (0, NONBLOCK):
        rc = -22
    elif limits is None:
        rc = -9
    else:
        obj = fd if object_id is None else object_id
        at = event.STATUS + obj * 8
        status, = struct.unpack_from("<Q", ctx, at)
        if new:
            struct.pack_into("<Q", ctx, at, (status & ~NONBLOCK) | flags)
        rc = 0
        if old:
            if not epwait.mapped(old, 64):
                rc = -14
            else:
                struct.pack_into("<8Q", expected, old - BASE, status & NONBLOCK, *limits, 0, 0, 0, 0)
    if target:
        libc, descriptor = target
        buf = C.create_string_buffer(bytes(page), len(page))
        raw = C.addressof(buf)
        source = raw + new - BASE if new >= BASE else new
        result = raw + old - BASE if old >= BASE else old
        got = sem.syscall(libc, ATTR, descriptor, source, result)
        require(got == rc and buf.raw == expected,
                f"Linux mq_getsetattr flags {flags} new {new} old {old} got {got} wanted {rc}")
    args = TAG | fd, new, old, MASK
    sem.frame_check(ns, ATTR, args, page, expected, ctx, rc)


def exercise(ns, libc=None):
    for fd, enabled, attr in itertools.product((0, 1), (0, NONBLOCK), ((1, 1), (3, 64), (10, 320))):
        parent.prepare(ns, (fd,))
        name = parent.unique_name()
        handles = []
        try:
            first_flags = RDWR | enabled | CLOEXEC
            handles.append(parent.open_queue(ns, name, first_flags | CREATE | parent.EXCL, 0,
                                             attr=attr, slot=fd, libc=libc))
            handles.append(parent.open_queue(ns, name, RDWR, 1, slot=fd, libc=libc))
            limits = (*attr, 0)
            target = handles[fd]
            other = handles[1 - fd]
            attributes(ns, fd, limits, target=target)
            attributes(ns, fd, limits, old=0, target=target)
            for flags in (1, 2, 3, 1024, 2049, 1 << 32, MASK):
                attributes(ns, fd, limits, flags=flags, target=target)
            attributes(ns, fd, limits, flags=0, new=1, target=target)
            attributes(ns, fd, limits, flags=NONBLOCK, old=1, target=target)
            attributes(ns, fd, limits, target=target)
            attributes(ns, fd, limits, flags=0, old=BASE + 77, target=target)
            attributes(ns, fd, limits, flags=NONBLOCK, old=BASE + 79, target=target)
            attributes(ns, fd, limits, flags=0, old=0, target=target)
            attributes(ns, 1 - fd, limits, target=other)
            parent.unlink(ns, name, slot=fd, libc=libc)
            attributes(ns, fd, limits, flags=NONBLOCK, target=target)
            attributes(ns, fd, limits, target=target)
            parent.flags_at(ns, fd, NONBLOCK | (CLOEXEC if not fd else 0), target)
            attributes(ns, 1 - fd, limits, target=other)
        finally:
            parent.cleanup(libc, name, handles)
    missing = (libc, -1) if libc else None
    for flags in (0, 1, NONBLOCK, MASK, None):
        attributes(ns, LOW, None, flags=flags, target=missing)
    attributes(ns, LOW, None, flags=0, new=1, target=missing)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    parent.prepare(ns, (0,))
    parent.open_queue(ns, b"check", CREATE | RDWR, 0, attr=(2, 80))
    for n in (0, 1, 31, 63, 64, 65):
        at = BASE + PAGE - n
        attributes(ns, 0, (2, 80, 0), flags=0, new=at)
        attributes(ns, 0, (2, 80, 0), flags=NONBLOCK, old=at)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for offset, value in ((128, NONBLOCK), (136, 3), (144, 64), (208, 0)):
        code.append(f"movq ${value}, {BASE + offset:#x}")
        struct.pack_into("<Q", page, offset, value)
    for offset, flags in ((288, 0), (368, NONBLOCK), (448, 0), (528, NONBLOCK), (608, 0)):
        struct.pack_into("<8Q", page, offset, flags, 3, 64, 0, 0, 0, 0, 0)
    calls = [
        (ATTR, (0, 0, 0), -9), (87, (BASE,), 0),
        (OPEN, (BASE, CREATE | RDWR | CLOEXEC, MODE, BASE + 128), 0),
        (32, (0,), 1), (OPEN, (BASE, RDWR, 0, 0), 2),
        (ATTR | TAG, (TAG | 1, BASE + 128, BASE + 288), 0),
        (ATTR, (0, 0, BASE + 368), 0), (ATTR, (2, 0, BASE + 448), 0),
        (72, (0, 3), NONBLOCK | CLOEXEC | RDWR), (UNLINK, (BASE,), 0),
        (ATTR, (0, BASE + 208, 1), -14), (72, (1, 3), CLOEXEC | RDWR),
        (ATTR, (1, BASE + 128, 0), 0), (ATTR, (0, BASE + 208, BASE + 528), 0),
        (ATTR, (1, 0, BASE + 608), 0), (436, (0, 2, 0), 0),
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
    (output / "mq_attributes-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

