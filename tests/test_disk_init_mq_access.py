#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify access modes on independent opens of one POSIX queue."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
import random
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
import test_disk_init_mq_notify as parent
from test_disk_init_credential_guest import check
from build_disk_init_mq_access import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OPEN, UNLINK, SEND, RECEIVE = parent.OPEN, parent.UNLINK, parent.SEND, parent.RECEIVE
CREATE, RDWR, MODE, NONBLOCK = parent.CREATE, parent.RDWR, parent.MODE, parent.NONBLOCK
READ_ONLY, WRITE_ONLY = 0, 1
mq, transfer = parent.mq, parent.parent
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def exercise(ns, libc=None):
    choices = random.Random(12345)
    for slot, first, second in itertools.product((0, 1), range(3), range(3)):
        mq.prepare(ns, (slot,))
        name = mq.unique_name()
        handles = []
        try:
            flags = first | NONBLOCK | CREATE | mq.EXCL
            handles.append(mq.open_queue(ns, name, flags, 0, attr=(2, 8), slot=slot, libc=libc))
            flags = second | NONBLOCK | mq.CLOEXEC
            handles.append(mq.open_queue(ns, name, flags, 1, slot=slot, libc=libc))
            for fd, mode in enumerate((first, second)):
                bits = NONBLOCK | (mq.CLOEXEC if fd else 0)
                mq.flags_at(ns, fd, bits, handles[fd], access=mode)
                if not fd:
                    mq.readiness(ns, fd, 260, handles[fd])
                transfer.transaction(ns, slot, SEND, 3, 9 + fd, fd=fd, target=handles[fd],
                                     bad_fd=mode == READ_ONLY)
            count = int(first != READ_ONLY) + int(second != READ_ONLY)
            transfer.parent.attributes(ns, 0, (2, 8, count), target=handles[0])
            mq.unlink(ns, name, slot=slot, libc=libc)
            for fd, mode in enumerate((second, first)):
                reader = 1 - fd
                transfer.transaction(ns, slot, RECEIVE, 8, fd=reader, target=handles[reader],
                                     bad_fd=mode == WRITE_ONLY)
                count -= int(mode != WRITE_ONLY and count != 0)
                transfer.parent.attributes(ns, reader, (2, 8, count), target=handles[reader])
            for iteration in range(64):
                fd = choices.randrange(2)
                mode = (first, second)[fd]
                nr = choices.choice((SEND, SEND, RECEIVE, RECEIVE, parent.NOTIFY))
                if nr == parent.NOTIFY:
                    method = parent.NONE if choices.randrange(3) else None
                    parent.notify(ns, slot, fd, method, target=handles[fd])
                    continue
                denied = mode == (READ_ONLY if nr == SEND else WRITE_ONLY)
                length = choices.randrange(10) if nr == SEND else choices.choice((7, 8, 9))
                priority = choices.choice((0, 2, 2, 13, 32767, 32768))
                out = choices.choice((0, 1, BASE + 171, BASE + 94))
                ptr = BASE + 171 if choices.randrange(11) else 0
                transfer.transaction(ns, slot, nr, length, priority, fd=fd, pointer=ptr,
                                     priority_ptr=out, timeout=(0, 0), seed=iteration,
                                     target=handles[fd], bad_fd=denied, clear_notify=True)
        finally:
            mq.cleanup(libc, name, handles)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    mq.prepare(ns, (0,))
    mq.open_queue(ns, b"reserved", CREATE | 3, -95, attr=(1, 8))
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    code.extend([f"movq $3, {BASE + 119:#x}", f"movq $8, {BASE + 127:#x}"])
    struct.pack_into("<QQ", page, 119, 3, 8)
    page[161:166] = b"alpha"
    struct.pack_into("<I", page, 181, 23)
    calls = [
        (87, (BASE,), 0),
        (OPEN, (BASE, CREATE | WRITE_ONLY | NONBLOCK, MODE, BASE + 111), 0),
        (OPEN, (BASE, READ_ONLY | NONBLOCK, 0, 0), 1),
        (72, (0, 3), NONBLOCK | WRITE_ONLY), (72, (1, 3), NONBLOCK),
        (SEND, (1, BASE, 5, 23, 0), -9), (SEND, (0, BASE, 5, 23, 0), 0),
        (RECEIVE, (0, BASE + 161, 8, BASE + 181, 0), -9),
        (32, (1,), 2), (3, (1,), 0), (UNLINK, (BASE,), 0),
        (RECEIVE, (2, BASE + 161, 8, BASE + 181, 0), 5),
        (SEND, (2, BASE, 5, 23, 0), -9), (436, (0, 2, 0), 0),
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
    (output / "mq_access-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

