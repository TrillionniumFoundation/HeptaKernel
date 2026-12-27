#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare FIFO allocation, stream ordering and endpoint lifetime with Linux."""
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
import test_disk_init_event_ops as parent
from test_disk_init_credential_guest import check
from build_disk_init_pipe_pair import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
PIPE, PIPE2, READ, WRITE = 22, 293, 0, 1
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
MARKER, PAGE = 0x50000000, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, PIPE, PIPE2}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def allocate(ns, nr=PIPE2, flags=NONBLOCK, *, ptr=BASE + 3, slot=0, full=False,
             overflow=None, linux=None):
    memfd.prepare(ns, slot, free=() if full else (slot,))
    ns.ctx[event.STATUS:event.STATUS + 64] = bytes(64)
    graph = create.GRAPH
    if overflow is not None:
        struct.pack_into("<Q", ns.ctx, graph + overflow, MASK)
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    expected = page.copy()
    options = flags if nr == PIPE2 else 0
    if options & ~(NONBLOCK | CLOEXEC | 0x4000 | 0x80):
        rc = -22
    elif options & (0x4000 | 0x80):
        rc = -95
    elif not epwait.mapped(ptr, 8):
        rc = -14
    elif overflow is not None:
        rc = -75
    elif full:
        rc = -28
    else:
        rc = 0
        inode = slot + 1
        for fd in (0, 1):
            struct.pack_into("<4Q", ctx, graph + fd * 32, 1, fd + 1, fd + 1, 0)
            struct.pack_into("<2Q", ctx, graph + 256 + fd * 16, 1, int(bool(options & CLOEXEC)))
            struct.pack_into("<6Q", ctx, graph + 384 + fd * 48, 1, inode, 0, fd + 1, 0, 1)
            struct.pack_into("<Q", ctx, event.STATUS + fd * 8, options & NONBLOCK)
        start = event.data_at(inode) - 16
        generation, = struct.unpack_from("<Q", ctx, start)
        struct.pack_into("<2Q4096x", ctx, start, generation + 1, 0)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o10600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
        struct.pack_into("<ii", expected, ptr - BASE, 0, 1)
    pair = None
    if linux:
        require(rc in (0, -14, -22) and (not ptr or epwait.mapped(ptr, 8)), "Linux pipe scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf) + ptr - BASE if ptr else 0
        got = sem.syscall(linux, nr, address, TAG | flags)
        require(got == rc, f"Linux pipe {nr} {flags} got {got} expected {rc}")
        actual = bytearray(buf.raw)
        if not rc:
            pair = struct.unpack_from("<ii", actual, ptr - BASE)
            require(min(pair) >= 0 and pair[0] != pair[1], "Linux pipe descriptor pair")
            struct.pack_into("<ii", actual, ptr - BASE, 0, 1)
        require(actual == expected, "Linux pipe output")
    sem.frame_check(ns, nr, (ptr, TAG | flags, MASK, MASK), page, expected, ctx, rc)
    return pair


def fifo_stat(inode):
    data = bytearray(create.modes.stat(inode, 0, 0))
    struct.pack_into("<I", data, 24, 0o10600)
    return data


def check_fifo(ns, slot=0, linux=None):
    for fd in (0, 1):
        page = bytearray(frames.PAGE)
        expected = page.copy()
        expected[11:155] = fifo_stat(slot + 1)
        if linux:
            st = os.fstat(linux[fd])
            require((st.st_mode, st.st_nlink, st.st_size) == (0o10600, 1, 0), "Linux FIFO stat")
        sem.frame_check(ns, 5, (TAG | fd, BASE + 11, MASK, MASK),
                        page, expected, bytearray(ns.ctx), 0)


def state(ctx, slot):
    raw, = struct.unpack_from("<Q", ctx, memfd.STATE + slot * 8)
    packed = raw - MARKER
    require(0 <= packed < 1 << 25 and packed % 8192 <= PAGE, "pipe state")
    return divmod(packed, 8192)


def io(ns, nr, count, *, ptr=BASE + 1, fd=None, slot=0, seed=3, linux=None):
    fd = nr if fd is None else fd
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    head, used = state(ctx, slot)
    offset = ptr - BASE
    if nr == WRITE and epwait.mapped(ptr, count):
        page[offset:offset + count] = bytes((seed + i * 17) & 255 for i in range(count))
    expected = page.copy()
    flags, = struct.unpack_from("<Q", ctx, event.STATUS + 8 * fd)
    unavailable = -11 if flags & NONBLOCK else -95
    length = min(count, used) if nr == READ else count
    if fd != nr:
        rc = -9
    elif count == 0:
        rc = 0
    elif nr == WRITE and count > PAGE:
        rc = -95
    elif (nr == READ and not used) or (nr == WRITE and count + used > PAGE):
        rc = unavailable
    elif not epwait.mapped(ptr, length):
        rc = -14
    else:
        rc = length
        pos = event.data_at(slot + 1)
        if nr == WRITE:
            for i in range(length):
                ctx[pos + (head + used + i) % PAGE] = page[offset + i]
            used += length
        else:
            for i in range(length):
                expected[offset + i] = ctx[pos + (head + i) % PAGE]
            head = (head + length) % PAGE
            used -= length
        struct.pack_into("<Q", ctx, memfd.STATE + slot * 8, MARKER + head * 8192 + used)
    if linux:
        libc, pair = linux
        require(rc != -95 and (not ptr or epwait.mapped(ptr, count)), "Linux stream span")
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf) + offset if ptr else 0
        got = sem.syscall(libc, nr, pair[fd], address, count)
        require(got == rc and buf.raw == expected, f"Linux pipe I/O {nr} {count} got {got} expected {rc}")
    sem.frame_check(ns, nr, (TAG | fd, ptr, count, MASK), page, expected, ctx, rc)


def poll(ns, *, slot=0, linux=None):
    page = bytearray(frames.PAGE)
    _, used = state(ns.ctx, slot)
    expected = page.copy()
    answers = (65 if used else 0, 260 if used < PAGE else 0)
    rc = sum(bool(item) for item in answers)
    for i in range(2):
        struct.pack_into("<iHH", page, 1 + 8 * i, i, 325, 0xface)
        struct.pack_into("<iHH", expected, 1 + 8 * i, i, 325, answers[i])
    if linux:
        libc, pair = linux
        raw = b"".join(struct.pack("<iHH", fd, 325, 0xface) for fd in pair)
        target = b"".join(struct.pack("<iHH", fd, 325, result)
                          for fd, result in zip(pair, answers, strict=True))
        buf = C.create_string_buffer(raw, len(raw))
        got = sem.syscall(libc, 7, C.addressof(buf), 2, 0)
        require(got == rc and buf.raw == target, "Linux pipe readiness")
    sem.frame_check(ns, 7, (BASE + 1, TAG | 2, 0, MASK), page, expected, bytearray(ns.ctx), rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    for nr, flags, slot in itertools.product(
            (PIPE, PIPE2), (0, 1, 0x4000, 0x80, NONBLOCK, CLOEXEC, NONBLOCK | CLOEXEC, LOW), (0, 1)):
        allocate(ns, nr, flags, slot=slot)
    allocate(ns, full=True)
    for generation in (0, 32, 384, 432):
        allocate(ns, overflow=generation)
    for offset in range(PAGE + 1):
        allocate(ns, ptr=BASE + offset)
    for slot in (0, 1):
        allocate(ns, slot=slot)
        check_fifo(ns, slot)
        io(ns, READ, 17, slot=slot)
        io(ns, WRITE, PAGE, slot=slot, ptr=BASE)
        io(ns, WRITE, 1, slot=slot)
        poll(ns, slot=slot)
        io(ns, READ, PAGE - 3, slot=slot)
        for amount in (1, 2, 11, 127, 509, 1023, 2027, 4093):
            io(ns, WRITE, amount, slot=slot, seed=amount)
            io(ns, READ, amount, slot=slot)
            poll(ns, slot=slot)
        io(ns, READ, 3, slot=slot)
        for offset in range(PAGE - 18, PAGE + 1):
            io(ns, WRITE, 11, slot=slot, ptr=BASE + offset)
            io(ns, READ, 11, slot=slot, ptr=BASE + offset)
        io(ns, WRITE, PAGE + 1, slot=slot)
        io(ns, WRITE, 1, fd=0, slot=slot)
        io(ns, READ, 1, fd=1, slot=slot)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    allocate(ns, flags=1, linux=libc)
    allocate(ns, ptr=0, linux=libc)
    for nr, flags in ((PIPE, LOW), (PIPE2, 0), (PIPE2, NONBLOCK),
                      (PIPE2, CLOEXEC), (PIPE2, NONBLOCK | CLOEXEC)):
        pair = allocate(ns, nr, flags, linux=libc)
        try:
            check_fifo(ns, linux=pair)
            active = libc, pair
            poll(ns, linux=active)
            io(ns, WRITE, 3, fd=0, linux=active)
            io(ns, READ, 3, fd=1, linux=active)
            if nr == PIPE2 and flags & NONBLOCK:
                io(ns, READ, 8, linux=active)
            for seed, size in enumerate((1, 3, 17, 64, 199, 511, 1023, 2048, 4079)):
                io(ns, WRITE, size, seed=seed, linux=active)
                poll(ns, linux=active)
                io(ns, READ, size // 2, linux=active)
                io(ns, READ, size + 1, linux=active)
                poll(ns, linux=active)
        finally:
            os.close(pair[0])
            os.close(pair[1])
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<ii", page, 101, 0, 1)
    for at, value in ((151, 325 << 32), (159, 1 | (325 << 32)), (171, 325 << 32)):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)
    struct.pack_into("<H", page, 157, 65)
    struct.pack_into("<H", page, 165, 260)
    struct.pack_into("<H", page, 177, 16)
    page[201:203] = b"al"
    page[221:224] = b"pha"
    page[241:245] = b"beta"
    page[281:425] = page[427:571] = fifo_stat(1)
    calls = [
        (PIPE2, (BASE + 101, 3), -22), (PIPE, (BASE + 101,), -28),
        (87, (BASE,), 0), (PIPE, (0,), -14),
        (PIPE2 | TAG, (BASE + 101, TAG | NONBLOCK | CLOEXEC), 0),
        (72, (0, 1, 0), 1), (72, (1, 1, 0), 1),
        (72, (0, 3, 0), NONBLOCK), (72, (1, 3, 0), NONBLOCK | 1),
        (READ, (0, BASE + 201, 8), -11), (READ, (1, BASE + 201, 8), -9),
        (WRITE, (0, BASE, 5), -9), (WRITE, (1, BASE, 5), 5),
        (5, (0, BASE + 281), 0), (5, (1, BASE + 427), 0),
        (7, (BASE + 151, 2, 0), 2), (READ, (0, BASE + 201, 2), 2),
        (READ, (0, BASE + 221, 8), 3), (32, (1,), 2), (3, (1,), 0),
        (WRITE, (2, BASE + 8, 4), 4), (3, (2,), 0),
        (READ, (0, BASE + 241, 8), 4), (READ, (0, BASE + 251, 8), 0),
        (7, (BASE + 171, 1, 0), 1), (3, (0,), 0),
        (PIPE, (BASE + 101,), 0), (436, (0, 1, 0), 0),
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
    (output / "pipe_pair-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

