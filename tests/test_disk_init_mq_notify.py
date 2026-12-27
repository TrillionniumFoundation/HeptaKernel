#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare one-shot SIGEV_NONE registration and release on POSIX queues."""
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
import test_disk_init_mq_transfer as parent
from test_disk_init_credential_guest import check
from build_disk_init_mq_notify import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
NOTIFY = 244
OPEN, UNLINK, SEND, RECEIVE = parent.OPEN, parent.UNLINK, parent.SEND, parent.RECEIVE
CREATE, RDWR, MODE, NONBLOCK = parent.CREATE, parent.RDWR, parent.MODE, parent.NONBLOCK
mq = parent.mq
NONE = 1
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, NOTIFY}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def notify(ns, slot, fd, mode, *, ptr=BASE + 73, target=None, missing=False):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    if mode is None:
        ptr = 0
    if epwait.mapped(ptr, 64):
        struct.pack_into("<QII", page, ptr - BASE, MASK, 777, mode)
    at = event.data_at(slot + 1) + 304
    armed, = struct.unpack_from("<Q", ctx, at)
    if ptr and not epwait.mapped(ptr, 64):
        rc = -14
    elif mode not in (NONE, None):
        rc = -95 if mode in (0, 2) else -22
    elif missing:
        rc = -9
    elif armed and mode == NONE:
        rc = -16
    else:
        rc = 0
        struct.pack_into("<Q", ctx, at, int(mode == NONE))
    if target:
        libc, descriptor = target
        buf = C.create_string_buffer(bytes(page), len(page))
        raw = ptr if ptr < BASE else C.addressof(buf) + ptr - BASE
        got = sem.syscall(libc, NOTIFY, descriptor, raw)
        require(got == rc and buf.raw == page, f"Linux mq_notify method {mode} got {got} wanted {rc}")
    sem.frame_check(ns, NOTIFY, (TAG | fd, ptr, MASK, MASK), page, page.copy(), ctx, rc)


def exercise(ns, libc=None):
    for slot, sender, length in itertools.product((0, 1), (0, 1), (0, 3, 64)):
        mq.prepare(ns, (slot,))
        name = mq.unique_name()
        handles = []
        try:
            handles.append(mq.open_queue(ns, name, CREATE | mq.EXCL | RDWR | NONBLOCK,
                                         0, attr=(2, 64), slot=slot, libc=libc))
            handles.append(mq.open_queue(ns, name, RDWR | NONBLOCK, 1, slot=slot, libc=libc))

            def action(fd, mode):
                notify(ns, slot, fd, mode, target=handles[fd])

            def transfer(nr, count):
                parent.transaction(ns, slot, nr, count, fd=sender, target=handles[sender],
                                   clear_notify=True)

            invalid = (libc, -1) if libc else None
            notify(ns, slot, LOW, NONE, target=invalid, missing=True)
            notify(ns, slot, LOW, NONE, target=invalid, ptr=1, missing=True)
            for method in (3, 4, 8, LOW):
                action(sender, method)
            action(0, None)
            action(0, NONE)
            action(1, NONE)
            action(1, None)
            action(1, NONE)
            transfer(SEND, 65)
            action(0, NONE)
            transfer(SEND, length)
            action(0, NONE)
            transfer(SEND, 1)
            action(1, NONE)
            transfer(RECEIVE, 64)
            action(1, NONE)
            transfer(RECEIVE, 64)
            action(1, NONE)
            mq.unlink(ns, name, slot=slot, libc=libc)
            action(0, NONE)
            transfer(SEND, 4)
            action(1, NONE)
            action(0, None)
        finally:
            mq.cleanup(libc, name, handles)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    mq.prepare(ns, (0,))
    mq.open_queue(ns, b"queue", RDWR | CREATE, 0, attr=(1, 8))
    for method in (0, 2):
        notify(ns, 0, 0, method)
    notify(ns, 0, 0, NONE, ptr=BASE + 4033)
    notify(ns, 0, 0, NONE, ptr=BASE + 4032)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for offset, value in ((136, 2), (144, 16), (212, NONE)):
        code.append(f"movq ${value}, {BASE + offset:#x}")
        struct.pack_into("<Q", page, offset, value)
    page[281:286] = b"alpha"
    page[301:305] = b"beta"
    notification = BASE + 200
    calls = [
        (NOTIFY, (0, notification), -9), (87, (BASE,), 0),
        (OPEN, (BASE, CREATE | RDWR | NONBLOCK, MODE, BASE + 128), 0),
        (OPEN, (BASE, RDWR, 0, 0), 1), (NOTIFY | TAG, (TAG, notification), 0),
        (NOTIFY, (1, notification), -16), (3, (1,), 0),
        (NOTIFY, (0, notification), 0), (32, (0,), 1),
        (3, (1,), 0), (NOTIFY, (0, notification), 0),
        (SEND, (0, BASE, 5, 0, 0), 0), (NOTIFY, (0, notification), 0),
        (SEND, (0, BASE + 8, 4, 0, 0), 0), (NOTIFY, (0, notification), -16),
        (RECEIVE, (0, BASE + 281, 16, 0, 0), 5),
        (RECEIVE, (0, BASE + 301, 16, 0, 0), 4),
        (NOTIFY, (0, notification), -16), (UNLINK, (BASE,), 0),
        (NOTIFY, (0, 0), 0), (NOTIFY, (0, notification), 0), (3, (0,), 0),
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
    (output / "mq_notify-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

