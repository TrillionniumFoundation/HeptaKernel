#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise signalfd mask replacement, nonblocking reads and queued self notifications."""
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
import test_disk_init_memfd as memfd
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_counter as event
import test_disk_init_event_poll as ep
import test_disk_init_event_pwait as epwait
import test_disk_init_timerfd as parent
import test_disk_init_queued_signals as queued
from test_disk_init_credential_guest import check
from build_disk_init_signalfd import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OLD, NEW = 282, 289
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
STATUS, MARKER = event.STATUS, event.MARKER + 4
USR1, USR2 = 1 << 9, 1 << 11
BOTH = USR1 | USR2
sender = queued.sender
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, OLD, NEW}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def control(ns, nr, *, fd=LOW, slot=0, mask=BOTH, flags=NONBLOCK, ptr=BASE + 3, size=8,
            full=False, linux=None):
    if fd == LOW:
        memfd.prepare(ns, slot, free=() if full else (slot,))
        ns.ctx[STATUS:STATUS + 64] = bytes(64)
        sender.update(ns.ctx, BOTH)
    page = bytearray(frames.PAGE)
    ctx = bytearray(ns.ctx)
    args = TAG | fd, ptr, size, TAG | flags
    if epwait.mapped(ptr, 8):
        struct.pack_into("<Q", page, ptr - BASE, mask)
    options = 0 if nr == OLD else flags
    inode = slot + 1
    if size != 8:
        rc = -22
    elif not epwait.mapped(ptr, 8):
        rc = -14
    elif options & ~(CLOEXEC | NONBLOCK):
        rc = -22
    elif fd == LOW:
        rc = -28 if full else 0
    elif fd:
        rc = -9
    elif struct.unpack_from("<Q", ctx, memfd.STATE + slot * 8)[0] != MARKER:
        rc = -22
    else:
        rc = 0
    if not rc and fd == LOW:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph, 1, 1, 3, 0)
        struct.pack_into("<2Q", ctx, graph + 256, 1, int(bool(options & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384, 1, inode, 0, 3, 0, 1)
        base = event.data_at(inode) - 16
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<2Q4096x", ctx, base, generation + 1, 0)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER)
        struct.pack_into("<Q", ctx, STATUS, options & NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    if not rc:
        struct.pack_into("<Q", ctx, event.data_at(inode), mask & ~epwait.UNMASKABLE)
    if linux:
        libc, real = linux
        require(fd in (LOW, 0) and (not ptr or epwait.mapped(ptr, 8)), "Linux signal fd scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf) + ptr - BASE if ptr else 0
        got = sem.syscall(libc, nr, LOW if fd == LOW else real, address, size, TAG | flags)
        require(buf.raw == page and (got == rc if rc else got >= 0 if fd == LOW else got == real),
                f"Linux signalfd {nr} {args} got {got} expected {rc}")
    sem.frame_check(ns, nr, args, page, page, ctx, rc)
    return got if linux else rc


def record(sig, private, *, linux=False):
    pid, uid = (os.getpid(), os.getuid()) if linux else (1, 0)
    return struct.pack("<IIiII108x", sig, 0, -6 if private else 0, pid, uid)


def read(ns, *, inode=1, count=128, ptr=BASE + 101, linux=None):
    page = bytearray(frames.PAGE)
    expected, actual = page.copy(), page.copy()
    ctx = bytearray(ns.ctx)
    mask, = struct.unpack_from("<Q", ctx, event.data_at(inode))
    blocked, shared, local = sender.state(ctx)
    nb, = struct.unpack_from("<Q", ctx, STATUS)
    rc = -22 if count < 128 else -11 if nb & NONBLOCK else -95
    total = 0
    while count - total >= 128:
        private = bool(local & mask)
        pending = (local if private else shared) & mask
        if not pending:
            break
        bit = pending & -pending
        if private:
            local ^= bit
        else:
            shared ^= bit
        if not epwait.mapped(ptr + total, 128):
            rc = total or -14
            break
        start = ptr + total - BASE
        expected[start:start + 128] = record(bit.bit_length(), private)
        actual[start:start + 128] = record(bit.bit_length(), private, linux=True)
        total += 128
        rc = total
    sender.update(ctx, blocked, shared, local)
    if linux:
        libc, fd = linux
        require(rc != -95 and (not ptr or epwait.mapped(ptr, count)), "Linux signal read scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf) + ptr - BASE if ptr else 0
        got = sem.syscall(libc, 0, fd, address, count)
        require(got == rc and buf.raw == actual, f"Linux signalfd read {count} got {got} expected {rc}")
        signals = sum(1 << (n - 1) for n in signal.sigpending())
        require(signals & BOTH == shared | local, "remaining signalfd notifications")
    sem.frame_check(ns, 0, (TAG, ptr, count, MASK), page, expected, ctx, rc)


def poll(ns, *, linux=None):
    page = bytearray(frames.PAGE)
    struct.pack_into("<iHH", page, 3, 0, 325, 0xface)
    expected = page.copy()
    _, shared, thread = sender.state(ns.ctx)
    bits, = struct.unpack_from("<Q", ns.ctx, ep.COUNTER)
    rc = int(bool((shared | thread) & bits))
    struct.pack_into("<H", expected, 9, rc)
    if linux:
        libc, fd = linux
        p = C.create_string_buffer(struct.pack("<iHH", fd, 325, 0xface), 8)
        got = sem.syscall(libc, 7, C.addressof(p), 1, 0)
        require(got == rc and p.raw == struct.pack("<iHH", fd, 325, rc), "Linux signalfd poll")
    sem.frame_check(ns, 7, (BASE + 3, TAG | 1, TAG, MASK), page, expected, bytearray(ns.ctx), rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    for nr, options, size, slot in itertools.product(
            (OLD, NEW), (0, 1, NONBLOCK, CLOEXEC, NONBLOCK | CLOEXEC, LOW), (0, 8, TAG | 8), (0, 1)):
        created = control(ns, nr, slot=slot, flags=options, size=size)
        if created == 0:
            read(ns, inode=slot + 1)
            sender.update(ns.ctx, BOTH, USR1, USR2)
            read(ns, inode=slot + 1, count=256)
    control(ns, NEW, full=True)
    event.allocate(ns, event.EVENT2, 0, NONBLOCK)
    control(ns, NEW, fd=0)
    control(ns, NEW)
    for offset in range(4097):
        control(ns, NEW, fd=0, ptr=BASE + offset, mask=MASK)
        sender.update(ns.ctx, BOTH, USR1, USR2)
        read(ns, count=256, ptr=BASE + offset)
    for shared, local, mask, length in itertools.product(
            (0, USR1, USR2, BOTH), (0, USR1, USR2, BOTH), (0, USR1, USR2, MASK),
            (0, 127, 128, 129, 255, 256, 384, 512)):
        control(ns, OLD, fd=0, mask=mask)
        sender.update(ns.ctx, BOTH, shared, local)
        poll(ns)
        read(ns, count=length)
        poll(ns)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    targets = {signal.SIGUSR1, signal.SIGUSR2}
    signal.pthread_sigmask(signal.SIG_BLOCK, targets)
    require(not signal.sigpending() & targets, "unexpected pending notification")
    for nr, ptr, size in itertools.product((OLD, NEW), (0, BASE + 4088), (7, 8, TAG | 8)):
        if not ptr or size != 8:
            control(ns, nr, ptr=ptr, size=size, linux=(libc, None))
    for nr, options in ((OLD, LOW), (NEW, NONBLOCK), (NEW, NONBLOCK | CLOEXEC)):
        fd = control(ns, nr, flags=options, linux=(libc, None))
        try:
            active = libc, fd
            event.check_flags(ns, 0 if nr == OLD else options, active)
            for i in (0, 1):
                poll(ns, linux=active)
                for call, sig in ((queued.PROCESS, 10), (queued.THREAD, 12),
                                  (queued.THREAD, 10), (queued.PROCESS, 12)):
                    queued.verify(ns, call, sig, linux=libc)
                poll(ns, linux=active)
                read(ns, count=127, linux=active)
                if i == 0:
                    read(ns, count=512, linux=active)
                else:
                    control(ns, NEW, fd=0, mask=USR1, flags=0, linux=active)
                    read(ns, ptr=0, linux=active)
                    read(ns, linux=active)
                    poll(ns, linux=active)
                    control(ns, OLD, fd=0, mask=BOTH, linux=active)
                    poll(ns, linux=active)
                    read(ns, count=256, linux=active)
                poll(ns, linux=active)
            if nr == NEW:
                read(ns, linux=active)
            require(not signal.sigpending() & targets, "undrained signal descriptor")
        finally:
            os.close(fd)
    print(json.dumps(ns.calls))


def workload(*, blocked=False):
    code, page = ep.setup()
    for at, value in ((101, BOTH), (109, USR1), (117, USR2), (151, 325 << 32)):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)
    calls = [
        (NEW, (LOW, 0, 1, LOW), -22), (OLD, (LOW, 0, 8), -14),
        (NEW, (LOW, BASE + 101, 8, 1), -22), (OLD, (LOW, BASE + 101, 8), -28),
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (NEW | TAG, (TAG | LOW, BASE + 101, 8, TAG | NONBLOCK | CLOEXEC), 0),
        (72, (0, 1, 0), 1), (72, (0, 3, 0), NONBLOCK | 2),
        (0, (0, BASE + 801, 127), -22), (0, (0, BASE + 801, 128), -11),
        (1, (0, BASE + 27, 8), -22), (7, (BASE + 151, 1, 0), 0),
    ]
    if blocked:
        for nr, at in ((queued.PROCESS, 301), (queued.THREAD, 501)):
            page[at:at + 128] = queued.record(nr)
            code.extend([f"movl ${BASE + at:#x}, %edi", "movl $16, %ecx", "xorl %eax, %eax",
                         "rep stosq", f"movl $1, {BASE + at + 16:#x}"])
            if nr == queued.THREAD:
                code.append(f"movl $-6, {BASE + at + 8:#x}")
        code.extend([f"movq $0, {BASE + 165:#x}", f"movw $1, {BASE + 169:#x}",
                     f"movq $0, {BASE + 175:#x}"])
        struct.pack_into("<Q", page, 165, (1 << 48) | (1 << 32))
        struct.pack_into("<Q", page, 175, 0)
        page[801:929] = record(12, True)
        page[929:1057] = record(10, False)
        calls.extend([
            (14, (2, BASE + 101, 0, 8), 0),
            (queued.PROCESS, (1, 10, BASE + 301), 0),
            (queued.THREAD, (1, 1, 12, BASE + 501), 0),
            (7, (BASE + 165, 1, 0), 1),
            (0, (0, BASE + 801, 256), 256), (0, (0, BASE + 1101, 128), -11),
            (14, (2, BASE + 175, 0, 8), 0),
        ])
    calls.extend([
        (32, (0,), 1), (3, (0,), 0),
        (OLD, (0, BASE + 109, 8), -9), (OLD | TAG, (1, BASE + 109, 8), 1),
        (NEW, (1, BASE + 117, 8, 0), 1), (72, (1, 3, 0), NONBLOCK | 2),
        (0, (1, BASE + 1101, 128), -11), (3, (1,), 0),
        (OLD, (LOW, BASE + 101, 8), 0), (0, (0, BASE + 1101, 128), -95),
        (3, (0,), 0),
    ])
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
    (output / "signalfd-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

