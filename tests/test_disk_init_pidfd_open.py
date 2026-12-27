#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check pidfd allocations, delivery scope and self process advice against Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import mmap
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
import test_disk_init_memfd as memfd
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_counter as event
import test_disk_init_event_poll as ep
import test_disk_init_event_pwait as epwait
import test_disk_init_mq_status as parent
import test_disk_init_pidfd_signal as signals
from test_disk_init_credential_guest import check
from build_disk_init_pidfd_open import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OPEN, SEND, ADVISE = 434, 424, 440
PROCESS, THREAD, NONBLOCK = 0x58000000, 128, event.NONBLOCK
MASKED = (1 << 9) | (1 << 11)
mq = parent.mq
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, OPEN}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def allocate(ns, slot, pid, flags, rc, libc=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    if rc >= 0:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32 * rc, 1, rc + 1, 3, 0)
        struct.pack_into("<2Q", ctx, graph + 256 + 16 * rc, 1, 1)
        struct.pack_into("<6Q", ctx, graph + 384 + 48 * rc, 1, slot + 1, 0, 3, 0, 1)
        base = event.data_at(slot + 1) - 16
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<2Q4096x", ctx, base, generation + 1, 0)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, PROCESS + int(bool(flags & THREAD)))
        struct.pack_into("<Q", ctx, event.STATUS + 8 * rc, flags & NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    sem.frame_check(ns, OPEN, (TAG | pid, TAG | flags, MASK, MASK), page, page, ctx, rc)
    if libc:
        task = os.getpid() if pid == 1 else pid
        got = sem.syscall(libc, OPEN, TAG | task, TAG | flags)
        require(got >= 0 if rc >= 0 else got == rc, f"Linux pidfd_open {task} {flags} got {got}")
        if got >= 0:
            return libc, got
    return None


def send(ns, fd, thread, sig, flags, target=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    local = flags == 1 or (not flags and thread)
    rc = -22 if flags == 3 else signals.post(ctx, sig, local)
    args = TAG | fd, TAG | sig, 0, TAG | flags
    if target:
        libc, descriptor = target
        got = sem.syscall(libc, SEND, descriptor, *args[1:])
        require(got == rc, f"Linux pidfd_send_signal {sig} {flags} got {got}")
    sem.frame_check(ns, SEND, args, page, page, ctx, rc)
    if target:
        signals.consume(ns, libc)
    else:
        signals.update(ns.ctx, MASKED)


def advice(ns, fd, mode, target=None):
    page = bytearray(frames.PAGE)
    struct.pack_into("<QQ", page, 3, BASE, 4096)
    args = TAG | fd, BASE + 3, 1, TAG | mode, TAG
    if target:
        libc, descriptor = target
        with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as memory:
            address = C.addressof(C.c_char.from_buffer(memory))
            memory[:] = page
            struct.pack_into("<Q", memory, 3, address)
            expected = bytes(4096) if mode == 4 else memory[:]
            rc = sem.syscall(libc, ADVISE, descriptor, address + 3, *args[2:])
            require(rc == 4096 and memory[:] == expected, f"Linux self process_madvise got {rc}")
    output = bytes(4096) if mode == 4 else page
    sem.frame_check(ns, ADVISE, args, page, output, bytearray(ns.ctx), 4096)


def io(ns, fd, target=None):
    page = bytearray(frames.PAGE)
    for nr in (0, 1, 8, 17, 18):
        rc = -29 if nr == 8 else -22
        args = TAG | fd, BASE + 7, 0 if nr == 8 else 8, 0
        if target:
            libc, descriptor = target
            saved = C.create_string_buffer(bytes(page), len(page))
            got = sem.syscall(libc, nr, descriptor, C.addressof(saved) + 7, *args[2:])
            require(got == rc and saved.raw == page, f"Linux pidfd operation {nr} got {got}")
        sem.frame_check(ns, nr, args, page, page, bytearray(ns.ctx), rc)


def exercise(ns, libc=None):
    for slot, flags in itertools.product(range(2), (0, THREAD, NONBLOCK, THREAD | NONBLOCK)):
        mq.prepare(ns, (slot,))
        signals.update(ns.ctx, MASKED)
        struct.pack_into("<Q", ns.ctx, 122728, 0)
        for task, bits, error in ((0, flags, -22), (LOW, flags, -22), (0x7fffffff, flags, -3),
                                  (1, 1, -22), (1, event.CLOEXEC, -22), (1, 8, -22)):
            allocate(ns, slot, task, bits, error, libc)
        target = allocate(ns, slot, 1, flags, 0, libc)
        try:
            mq.flags_at(ns, 0, flags, target, access=2 | (flags & THREAD))
            mq.readiness(ns, 0, 0, target)
            io(ns, 0, target)
            for sig, how in itertools.product((0, 10, 12, 65), (0, 1, 2, 3)):
                send(ns, 0, bool(flags & THREAD), sig, how, target)
            for mode in (3, 4):
                advice(ns, 0, mode, target)
        finally:
            if target:
                os.close(target[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    mq.prepare(ns, ())
    allocate(ns, 0, 1, 0, -28)
    mq.prepare(ns, (0, 1))
    allocate(ns, 0, 1, THREAD, 0)
    allocate(ns, 1, 1, NONBLOCK, 1)
    allocate(ns, 0, 1, 0, -28)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    blocked = {signal.SIGUSR1, signal.SIGUSR2}
    signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
    require(not signal.sigpending() & blocked, "unrelated pending signal")
    exercise(ns, libc)
    require(not signal.sigpending() & blocked, "unexpected remaining signal")
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    code.extend(["movq $0x600000, 0x600041", "movq $4096, 0x600049"])
    struct.pack_into("<QQ", page, 65, BASE, 4096)
    calls = [
        (OPEN, (1, 0), -28), (87, (BASE,), 0), (OPEN, (0, 0), -22),
        (OPEN, (0x7fffffff, 0), -3), (OPEN, (1, 1), -22),
        (OPEN | TAG, (TAG | 1, TAG | THREAD | NONBLOCK), 0),
        (72, (0, 1), 1), (72, (0, 3), 2 | THREAD | NONBLOCK),
        (32, (0,), 1), (3, (0,), 0), (72, (1, 3), 2 | THREAD | NONBLOCK),
        (SEND, (0, 0, 0, 0), -9), (SEND, (1, 0, 0, 0), 0),
        (SEND, (1, 65, 0, 0), -22), (ADVISE, (1, BASE + 65, 1, 3, 0), 4096),
        (0, (1, BASE + 3, 8), -22), (8, (1, 0, 0), -29), (3, (1,), 0),
        (OPEN, (1, 0), 0), (72, (0, 3), 2), (3, (0,), 0),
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
    (output / "pidfd_open-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

