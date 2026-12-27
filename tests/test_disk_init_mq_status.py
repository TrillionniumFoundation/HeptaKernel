#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify POSIX queue status text, partial copies, seeks and shared positions."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import mmap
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
import test_disk_init_mq_access as parent
from test_disk_init_credential_guest import check
from build_disk_init_mq_status import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OPEN, UNLINK, SEND, RECEIVE = parent.OPEN, parent.UNLINK, parent.SEND, parent.RECEIVE
CREATE, RDWR, MODE, NONBLOCK = parent.CREATE, parent.RDWR, parent.MODE, parent.NONBLOCK
READ_ONLY, WRITE_ONLY = 0, 1
mq, transfer, notify = parent.mq, parent.transfer, parent.parent
READ, WRITE, SEEK, PREAD, PWRITE = 0, 1, 8, 17, 18
PAGE = 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def status(amount, armed, pid=1):
    owner = pid if armed else 0
    return f"QSIZE:{amount:<10} NOTIFY:{int(armed):<5} SIGNO:0     NOTIFY_PID:{owner:<6}\n".encode()


def scalar(ns, fd, nr, a, b, *, offset=0, amount=0, armed=False, target=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    obj, mode = struct.unpack_from("<2Q", ctx, create.GRAPH + 32 * fd + 8)
    field = create.GRAPH + 400 + 48 * (obj - 1)
    cursor, = struct.unpack_from("<Q", ctx, field)
    args = TAG | fd, a & MASK, b & MASK, offset & MASK

    def expected(pid):
        data = page.copy()
        if nr == SEEK:
            whence = b & LOW
            if whence > 4:
                return -22, data
            if whence >= 3 and a >= 80:
                return -6, data
            pos = 80 if whence == 4 else a + {1: cursor, 2: 80}.get(whence, 0)
            return (pos if 0 <= pos < 1 << 63 else -22), data
        if nr in (PREAD, PWRITE) and offset < 0:
            return -22, data
        reading = nr in (READ, PREAD)
        if not mode & (1 if reading else 2):
            return -9, data
        if not reading:
            return -22, data
        if (a & MASK) + (b & MASK) > 1 << 47:
            return -14, data
        pos = cursor if nr == READ else offset
        if pos + b >= 1 << 63:
            return -22, data
        content = status(amount, armed, pid)[pos:pos + b]
        if not content:
            return 0, data
        index = a - BASE
        if not 0 <= index < PAGE:
            return -14, data
        chunk = content[:PAGE - index]
        data[index:index + len(chunk)] = chunk
        return len(chunk), data

    rc, output = expected(1)
    if rc >= 0 and nr in (READ, SEEK):
        struct.pack_into("<Q", ctx, field, rc if nr == SEEK else cursor + rc)
    if target:
        libc, descriptor = target
        wanted, reference = expected(os.getpid())
        with mmap.mmap(-1, PAGE * 2) as region:
            region[:PAGE] = page
            start = C.addressof(C.c_ubyte.from_buffer(region))
            guard = C.c_void_p(start + PAGE)
            require(libc.mprotect(guard, PAGE, 0) == 0, "Linux guard page")
            try:
                ptr = start + a - BASE if nr != SEEK and BASE <= a <= BASE + PAGE else a
                got = sem.syscall(libc, nr, descriptor, ptr & MASK, b & MASK, offset & MASK)
                require(got == wanted and region[:PAGE] == reference,
                        f"Linux queue status {nr} {a} {b} {offset} got {got} expected {wanted}")
            finally:
                require(libc.mprotect(guard, PAGE, mmap.PROT_READ | mmap.PROT_WRITE) == 0,
                        "restore Linux guard page")
    sem.frame_check(ns, nr, args, page, output, ctx, rc)


def exercise(ns, libc=None):
    for slot, mode in itertools.product(range(2), range(3)):
        mq.prepare(ns, (slot,))
        name = mq.unique_name()
        targets = []
        try:
            targets.append(mq.open_queue(ns, name, CREATE | mq.EXCL | RDWR | NONBLOCK, 0,
                                         slot=slot, attr=(10, 320), libc=libc))
            targets.append(mq.open_queue(ns, name, mode, 1, slot=slot, libc=libc))
            amount = 0

            def action(nr, a, b, fd=1, **options):
                scalar(ns, fd, nr, a, b, amount=amount, target=targets[fd], **options)

            for nr in (READ, WRITE, PREAD, PWRITE):
                for ptr, count in ((0, 0), (1, 7), (BASE + 59, 7), (BASE + 1, MASK)):
                    action(nr, ptr, count)
                if nr == PREAD:
                    action(nr, BASE + 11, 1, offset=(1 << 63) - 1)
                if nr in (PREAD, PWRITE):
                    action(nr, BASE + 11, 1, offset=-1)
            for length in (1, 3, 8, 17, 59, 60):
                action(PREAD, BASE + PAGE - length, 70)
            action(SEEK, 0, 0)
            action(READ, BASE + PAGE - 7, 60)
            action(READ, BASE + 108, 90)
            action(READ, BASE + 108, 1)
            for whence in (0, 1, 2, 3, 4, 5, TAG | 2):
                for delta in (-1, 0, 59, 60, 79, 80, 150, 4097, (1 << 63) - 1):
                    action(SEEK, delta, whence)
                    action(READ, BASE + 96, 7)
            action(SEEK, 0, 0)
            for length in (0, 9, 1, 89, 1, 320, 320, 320, 320, 320):
                transfer.transaction(ns, slot, SEND, length, target=targets[0])
                amount += length
                action(PREAD, BASE + 15, 65, 0)
                action(PREAD, BASE + 15, 9, offset=3)
            mq.unlink(ns, name, slot=slot, libc=libc)
            notify.notify(ns, slot, 0, notify.NONE, target=targets[0])
            action(PREAD, BASE + 1, 65, 0, armed=True)
            notify.notify(ns, slot, 0, None, target=targets[0])
            for length in (0, 9, 1, 89, 1, 320, 320, 320, 320, 320):
                transfer.transaction(ns, slot, RECEIVE, 320, target=targets[0])
                amount -= length
                action(PREAD, BASE + 17, 100, 0)
            action(READ, BASE + 12, 80)
        finally:
            mq.cleanup(libc, name, targets)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for offset, value in ((136, 2), (144, 16), (212, notify.NONE)):
        code.append(f"movq ${value}, {BASE + offset:#x}")
        struct.pack_into("<Q", page, offset, value)
    page[290:350] = status(0, False)
    page[362:422] = status(0, True)
    page[435:495] = status(5, False)
    page[511:521] = status(5, False)[50:]
    calls = [
        (87, (BASE,), 0), (OPEN, (BASE, CREATE | RDWR | NONBLOCK, MODE, BASE + 128), 0),
        (32, (0,), 1), (READ, (0, BASE + 290, 11), 11),
        (READ, (1, BASE + 301, 80), 49), (READ, (0, BASE + 150, 1), 0),
        (notify.NOTIFY, (1, BASE + 200), 0), (PREAD, (0, BASE + 362, 80, 0), 60),
        (SEEK, (1, 0, 1), 60), (SEND, (0, BASE, 5, 0, 0), 0),
        (UNLINK, (BASE,), 0), (SEEK, (1, 0, 0), 0), (READ, (0, BASE + 435, 80), 60),
        (SEEK, (1, 0, 2), 80), (SEEK, (1, MASK - 29, 1), 50),
        (READ, (0, BASE + 511, 80), 10), (SEEK, (0, 80, 3), -6),
        (SEEK, (0, 79, 4), 80), (436, (0, 1, 0), 0),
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
    (output / "mq_status-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

