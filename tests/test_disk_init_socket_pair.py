#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare anonymous AF_UNIX stream socket pairs and bidirectional I/O with Linux."""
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
import test_disk_init_inotify_close as parent
from test_disk_init_credential_guest import check
from build_disk_init_socket_pair import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
PAIR, READ, WRITE, READV, WRITEV = 53, 0, 1, 19, 20
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
MARKER, PAGE, CAP = 0x54000000, 4096, 2016
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, PAIR}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def allocate(ns, flags=NONBLOCK, *, ptr=BASE + 3, slot=0, full=False, overflow=None,
             family=1, kind=1, protocol=0, linux=None):
    memfd.prepare(ns, slot, free=() if full else (slot,))
    ns.ctx[event.STATUS:event.STATUS + 64] = bytes(64)
    graph = create.GRAPH
    if overflow is not None:
        struct.pack_into("<Q", ns.ctx, graph + overflow, MASK)
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    expected = page.copy()
    options = flags | kind
    args = TAG | family, TAG | options, TAG | protocol, ptr
    if options & ~(NONBLOCK | CLOEXEC | 15):
        rc = -22
    elif not epwait.mapped(ptr, 8):
        rc = -14
    elif family != 1 or (options & 15) != 1 or protocol not in (0, 1):
        rc = -95
    elif overflow is not None:
        rc = -75
    elif full:
        rc = -28
    else:
        rc = 0
        inode = slot + 1
        for fd in (0, 1):
            struct.pack_into("<4Q", ctx, graph + fd * 32, 1, fd + 1, 3, 0)
            struct.pack_into("<2Q", ctx, graph + 256 + fd * 16, 1, int(bool(options & CLOEXEC)))
            struct.pack_into("<6Q", ctx, graph + 384 + fd * 48, 1, inode, fd, 3, 0, 1)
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
        require(rc in (0, -14, -22) and (not ptr or epwait.mapped(ptr, 8)), "Linux socket scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf) + ptr - BASE if ptr else 0
        got = sem.syscall(linux, PAIR, *args[:3], address)
        require(got == rc, f"Linux socketpair {args} {flags} got {got} expected {rc}")
        actual = bytearray(buf.raw)
        if not rc:
            pair = struct.unpack_from("<ii", actual, ptr - BASE)
            require(min(pair) >= 0 and pair[0] != pair[1], "Linux socket descriptor pair")
            struct.pack_into("<ii", actual, ptr - BASE, 0, 1)
        require(actual == expected, "Linux socket output")
    sem.frame_check(ns, PAIR, args, page, expected, ctx, rc)
    return pair


def stream(ns, nr, fd, count, *, slot=0, offset=71, seed=3, linux=None):
    read = nr in (READ, READV)
    vector = nr in (READV, WRITEV)
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    base = event.data_at(slot + 1)
    queue_id = fd if read else 1 - fd
    field = base + 8 * queue_id
    used, = struct.unpack_from("<Q", ctx, field)
    data = base + 64 + CAP * queue_id
    amount = min(count, used if read else CAP - used)
    pieces = [(offset, count)]
    args = (TAG | fd, BASE + offset, count, MASK)
    if vector:
        first = count // 3
        pieces = [(offset, first), (0, 0), (offset + first + 9, count - first)]
        args = (TAG | fd, BASE + 1, 3, MASK)
        for i, (start, length) in enumerate(pieces):
            struct.pack_into("<2Q", page, 1 + 16 * i, BASE + start, length)
    positions = [start + i for start, length in pieces for i in range(length)]
    if not read:
        for i, at in enumerate(positions):
            if 0 <= at < PAGE:
                page[at] = (seed + i * 13) % 256
    expected = page.copy()
    if count and not amount:
        flags, = struct.unpack_from("<Q", ctx, event.STATUS + fd * 8)
        rc = -11 if flags & NONBLOCK else -95
    elif not all(0 <= at < PAGE for at in positions[:amount]):
        rc = -14
    else:
        rc = amount
        start = data + used
        if read:
            for i, at in enumerate(positions[:amount]):
                expected[at] = ctx[data + i]
            ctx[data:data + used - amount] = ctx[data + amount:data + used]
            used -= amount
        else:
            ctx[start:start + amount] = bytes(page[i] for i in positions[:amount])
            used += amount
        struct.pack_into("<Q", ctx, field, used)
    if linux:
        libc, pair = linux
        require(rc != -95 and all(0 <= i < PAGE for i in positions), "Linux stream span")
        buf = C.create_string_buffer(bytes(page), len(page))
        ptr = C.addressof(buf) + offset
        if vector:
            active = (C.c_uint64 * 6)()
            for i, (p, length) in enumerate(pieces):
                active[2*i], active[2*i+1] = C.addressof(buf) + p, length
            ptr = C.addressof(active)
        got = sem.syscall(libc, nr, pair[fd], ptr, args[2])
        require(got == rc and buf.raw == expected, f"Linux {nr} stream {args} returned {got} wanted {rc}")
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)


def readiness(ns, slot=0, *, linux=None):
    page = bytearray(frames.PAGE)
    pending = struct.unpack_from("<2Q", ns.ctx, event.data_at(slot + 1))
    answers = tuple((65 if pending[i] else 0) | (260 if pending[1-i] < CAP else 0)
                    for i in (0, 1))
    for i in (0, 1):
        expected = page.copy()
        struct.pack_into("<I", expected, 9, pending[i])
        if linux:
            libc, pair = linux
            buf = C.create_string_buffer(bytes(page), len(page))
            got = sem.syscall(libc, 16, pair[i], 21531, C.addressof(buf) + 9)
            require(got == 0 and buf.raw == expected, f"Linux socket bytes {pending}")
        sem.frame_check(ns, 16, (TAG | i, TAG | 21531, BASE + 9, MASK),
                        page, expected, bytearray(ns.ctx), 0)
    expected = page.copy()
    for i in (0, 1):
        struct.pack_into("<iHH", page, 1 + 8 * i, i, 325, 0xffff)
        struct.pack_into("<iHH", expected, 1 + 8 * i, i, 325, answers[i])
    rc = sum(bool(x) for x in answers)
    if linux:
        raw = b"".join(struct.pack("<iHH", fd, 325, 0xffff) for fd in pair)
        buf = C.create_string_buffer(raw, 16)
        got = sem.syscall(libc, 7, C.addressof(buf), 2, 0)
        actual = tuple(struct.unpack_from("<H", buf.raw, 6 + i * 8)[0] for i in (0, 1))
        require(got == rc and actual == answers, "Linux socket poll")
    sem.frame_check(ns, 7, (BASE + 1, 2, 0, MASK), page, expected, bytearray(ns.ctx), rc)


def exchange(ns, slot, *, linux=None):
    for amount in (1, 3, 17, 97, 257, 1001):
        stream(ns, READ, 0, 1, slot=slot, linux=linux)
        stream(ns, WRITE, 0, amount + 3, slot=slot, seed=amount, linux=linux)
        stream(ns, WRITEV, 1, amount, slot=slot, seed=amount + 32, linux=linux)
        readiness(ns, slot, linux=linux)
        stream(ns, READV, 0, amount + 1, slot=slot, linux=linux)
        stream(ns, READ, 1, 2, slot=slot, linux=linux)
        stream(ns, READ, 1, amount + 2, slot=slot, linux=linux)
        readiness(ns, slot, linux=linux)


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot, family, protocol, kind in itertools.product((0, 1), (1, 2), (0, 1, 2), (0, 1, 2, 5)):
        allocate(ns, slot=slot, family=family, protocol=protocol, kind=kind)
    allocate(ns, full=True)
    for generation in (0, 32, 384, 432):
        allocate(ns, overflow=generation)
    for offset in range(PAGE + 1):
        allocate(ns, ptr=BASE + offset)
    for slot in (0, 1):
        allocate(ns, slot=slot)
        exchange(ns, slot)
        for fd in (0, 1):
            stream(ns, WRITE, fd, CAP - 1, slot=slot)
            stream(ns, WRITEV, fd, 8, slot=slot)
            stream(ns, WRITE, fd, 1, slot=slot)
            readiness(ns, slot)
            stream(ns, READ, 1 - fd, CAP, slot=slot)
            for offset in range(PAGE - 16, PAGE + 1):
                stream(ns, WRITE, fd, 8, slot=slot, offset=offset)
                stream(ns, READ, 1 - fd, 8, slot=slot, offset=offset)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    allocate(ns, flags=0x100, linux=libc)
    allocate(ns, ptr=0, linux=libc)
    for slot, flags in itertools.product((0, 1), (NONBLOCK, NONBLOCK | CLOEXEC)):
        pair = allocate(ns, flags=flags, protocol=slot, slot=slot, linux=libc)
        try:
            exchange(ns, slot, linux=(libc, pair))
        finally:
            os.close(pair[1])
            os.close(pair[0])
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<ii", page, 101, 0, 1)
    page[121:126], page[131:135] = b"alpha", b"beta"
    page[151:155] = b"beta"
    struct.pack_into("<I", page, 141, 4)
    pollfd = 1 | (325 << 32)
    code.extend([f"movabs ${pollfd:#x}, %rax", f"movq %rax, {BASE + 161:#x}"])
    struct.pack_into("<Q", page, 161, pollfd)
    struct.pack_into("<H", page, 167, 341)
    calls = [
        (PAIR, (1, 0x101, 0, BASE + 101), -22), (PAIR, (1, 1, 0, BASE + 101), -28),
        (87, (BASE,), 0), (PAIR, (1, 1, 0, 0), -14),
        (PAIR | TAG, (TAG | 1, TAG | 1 | NONBLOCK | CLOEXEC, TAG, BASE + 101), 0),
        (72, (0, 1, 0), 1), (72, (1, 3, 0), NONBLOCK | 2),
        (READ, (0, BASE + 131, 8), -11), (WRITE, (0, BASE, 5), 5),
        (WRITE, (1, BASE + 8, 4), 4), (16, (0, 21531, BASE + 141), 0),
        (READ, (1, BASE + 121, 11), 5), (READ, (0, BASE + 131, 8), 4),
        (32, (0,), 2), (3, (0,), 0), (WRITE, (2, BASE + 8, 4), 4), (3, (2,), 0),
        (READ, (1, BASE + 151, 7), 4), (READ, (1, BASE + 171, 3), 0),
        (7, (BASE + 161, 1, 0), 1), (3, (1,), 0),
        (PAIR, (1, 1, 0, BASE + 101), 0), (436, (0, 1, 0), 0),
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
    (output / "socket_pair-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

