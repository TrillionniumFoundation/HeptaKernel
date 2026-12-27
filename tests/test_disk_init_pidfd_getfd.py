#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare pidfd_getfd aliases and descriptor lifetime with Linux."""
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
import test_disk_init_pidfd_open as parent
from test_disk_init_credential_guest import check
from build_disk_init_pidfd_getfd import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
GETFD = 438
mq, status = parent.mq, parent.parent
THREAD, NONBLOCK = parent.THREAD, parent.NONBLOCK
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, GETFD}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def duplicate(ns, owner, source, rc, *, flags=0, handles=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    if rc >= 0:
        table = create.GRAPH
        row = table + 32 * rc
        generation, prior = struct.unpack_from("<QQ", ctx, row)
        require(not prior and generation < MASK, "duplicate target is not free")
        obj, mode = struct.unpack_from("<QQ", ctx, table + 32 * source + 8)
        require(1 <= obj <= 8 and 1 <= mode <= 3, "invalid source")
        count_at = table + 384 + (obj - 1) * 48 + 40
        count, = struct.unpack_from("<Q", ctx, count_at)
        struct.pack_into("<Q", ctx, count_at, count + 1)
        struct.pack_into("<4Q", ctx, row, generation + 1, obj, mode, 0)
        struct.pack_into("<2Q", ctx, table + 256 + rc * 16, generation + 1, 1)
    args = TAG | owner, TAG | source, TAG | flags, MASK
    sem.frame_check(ns, GETFD, args, page, page, ctx, rc)
    if handles:
        libc = handles[0][0]

        def remote(fd):
            return handles[fd][1] if fd < len(handles) else LOW

        got = sem.syscall(libc, GETFD, TAG | remote(owner), TAG | remote(source), TAG | flags)
        require(got >= 0 if rc >= 0 else got == rc, f"Linux pidfd_getfd {owner} {source} got {got}")
        if got >= 0:
            require(sem.syscall(libc, 72, got, 1) == 1, "fetched descriptor must be close-on-exec")
            return libc, got
    return None


def exercise(ns, libc=None):
    for flags, mode in itertools.product((0, THREAD, NONBLOCK, THREAD | NONBLOCK), range(3)):
        mq.prepare(ns, (0, 1))
        parent.signals.update(ns.ctx, parent.MASKED)
        name = mq.unique_name()
        handles = []
        try:
            handles.append(parent.allocate(ns, 0, 1, flags, 0, libc))
            handles.append(mq.open_queue(ns, name, mode | NONBLOCK | mq.CREATE | mq.EXCL, 1,
                                         slot=1, attr=(1, 64), libc=libc))
            mq.unlink(ns, name, slot=1, libc=libc)
            for process, source in ((0, LOW), (1, 0), (LOW, 0), (0, 7), (1, 7)):
                duplicate(ns, process, source, -9, handles=handles if libc else None)
                duplicate(ns, process, source, -22, flags=1, handles=handles if libc else None)
            duplicate(ns, 0, 1, -22, flags=LOW, handles=handles if libc else None)
            for fd, (owner, source) in enumerate(((0, 0), (2, 1), (0, 3), (2, 2), (5, 4), (5, 5)), 2):
                target = duplicate(ns, owner, source, fd, handles=handles if libc else None)
                handles.append(target)
                if fd in (2, 5, 7):
                    mq.flags_at(ns, fd, flags, target, access=2 | (flags & THREAD))
                    mq.readiness(ns, fd, 0, target)
                    parent.send(ns, fd, bool(flags & THREAD), 0, 0, target)
                else:
                    mq.flags_at(ns, fd, NONBLOCK, target, access=mode)
                    mq.readiness(ns, fd, 260, target)
                    status.scalar(ns, fd, status.READ, BASE + 9, 15, target=target)
                    status.scalar(ns, 1, status.SEEK, 0, 1, target=handles[1])
            status.scalar(ns, 1, status.READ, BASE + 19, 32, target=handles[1])
            status.scalar(ns, 6, status.SEEK, 0, 1, target=handles[6])
        finally:
            if libc:
                for _, fd in handles:
                    os.close(fd)
                if len(handles) >= 2:
                    raw = C.create_string_buffer(name)
                    require(sem.syscall(libc, mq.UNLINK, C.addressof(raw)) in (0, -2), "Linux queue cleanup")


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    duplicate(ns, 0, 0, -24)
    duplicate(ns, 0, LOW, -9)
    duplicate(ns, 0, 0, -22, flags=1)
    mq.prepare(ns, (0,))
    parent.allocate(ns, 0, 1, 0, 0)
    graph = create.GRAPH
    for generation in (MASK, 17):
        struct.pack_into("<Q", ns.ctx, graph + 32, generation)
        struct.pack_into("<Q", ns.ctx, graph + 272, generation)
        duplicate(ns, 0, 0, -75 if generation == MASK else 1)
    struct.pack_into("<Q", ns.ctx, graph + 424, 1)
    duplicate(ns, 0, 1, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for offset, value in ((136, 1), (144, 16)):
        code.append(f"movq ${value}, {BASE + offset:#x}")
        struct.pack_into("<Q", page, offset, value)
    page[281:341] = status.status(0, False)
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (parent.OPEN, (1, THREAD), 0),
        (mq.OPEN, (BASE, mq.CREATE | NONBLOCK, mq.MODE, BASE + 128), 1),
        (GETFD, (1, 0, 0), -9), (GETFD, (0, 1, 1), -22),
        (GETFD | TAG, (TAG, TAG, TAG), 2), (3, (0,), 0),
        (GETFD, (2, 1, 0), 0), (72, (0, 1), 1), (72, (0, 3), NONBLOCK),
        (0, (0, BASE + 281, 15), 15), (8, (1, 0, 1), 15),
        (mq.UNLINK, (BASE,), 0), (3, (1,), 0), (3, (2,), 0),
        (0, (0, BASE + 296, 80), 45), (GETFD, (2, 0, 0), -9), (3, (0,), 0),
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
    (output / "pidfd_getfd-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

