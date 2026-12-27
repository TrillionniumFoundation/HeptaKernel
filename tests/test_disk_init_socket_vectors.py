#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Linux sendmsg and recvmsg on UNIX stream pairs."""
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
import test_disk_init_socket_stat as parent
import test_disk_init_socket_shutdown as shut
from test_disk_init_credential_guest import check
from build_disk_init_socket_vectors import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SENDMSG, RECVMSG = 46, 47
DONTWAIT, NOSIGNAL, PEEK = 64, 16384, 2
PAIR, allocate = parent.PAIR, parent.allocate
CAP, PAGE = 2016, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, SENDMSG, RECVMSG}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def vector(ns, slot, nr, fd, lengths, *, flags=0, header=BASE + 59,
           vec=BASE + 139, count=None, name=0, capacity=17,
           ancillary=0, offset=413, linux=None):
    read = nr == RECVMSG
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    count = len(lengths) if count is None else count
    header_ok = epwait.mapped(header, 56)
    vectors_ok = not count or epwait.mapped(vec, count * 16)
    start, array = header - BASE, vec - BASE
    if header_ok:
        struct.pack_into("<QI", page, start, name, capacity)
        struct.pack_into("<4QI", page, start + 16, vec, count, BASE + 221, ancillary, LOW)
    entries, positions = [], []
    for i, length in enumerate(lengths):
        if vectors_ok:
            struct.pack_into("<QQ", page, array + 16 * i, BASE + offset, length)
        entries.append((offset, length))
        positions.extend(range(offset, offset + length))
        offset += length + 11
    if not read:
        for i, p in enumerate(positions):
            if 0 <= p < PAGE:
                page[p] = (i * 31 + 5) % 256
    expected = page.copy()
    queue_id = fd if read else 1 - fd
    base = event.data_at(slot + 1)
    at = base + 8 * queue_id
    data = base + 64 + CAP * queue_id
    used, = struct.unpack_from("<Q", ctx, at)
    closed = ctx[base + 16] & (1 << queue_id)
    amount = min(len(positions), used if read else CAP - used)
    if not header_ok:
        rc = -14
    elif name and capacity > 0x7fffffff:
        rc = -22
    elif name and capacity and not read:
        rc = -106 if epwait.mapped(name, min(capacity, 128)) else -14
    elif count > 1024:
        rc = -90
    elif (not read and ancillary) or flags & ~(DONTWAIT | (PEEK if read else NOSIGNAL)):
        rc = -95
    elif not vectors_ok:
        rc = -14
    elif closed and not read:
        rc = -32 if flags & NOSIGNAL else -95
    elif (read and not used and not closed) or (not read and positions and used == CAP):
        rc = -11
    elif not all(0 <= p < PAGE for p in positions[:amount]):
        rc = -14
    else:
        rc = amount
        if read:
            for i, p in enumerate(positions[:amount]):
                expected[p] = ctx[data + i]
            if not flags & PEEK:
                ctx[data:data + used - amount] = ctx[data + amount:data + used]
                used -= amount
            if name:
                struct.pack_into("<I", expected, start + 8, 0)
            struct.pack_into("<QI", expected, start + 40, 0, 0)
        else:
            ctx[data + used:data + used + amount] = bytes(page[p] for p in positions[:amount])
            used += amount
        struct.pack_into("<Q", ctx, at, used)
    if linux:
        libc, pair = linux
        require(rc != -95 and (header_ok or not header), "Linux header")
        require(not name or epwait.mapped(name, 128), "Linux address")
        require(not count or count > 1024 or vectors_ok or not vec, "Linux vectors")
        require(all(0 <= p < PAGE for p in positions), "Linux payload")
        buf = C.create_string_buffer(bytes(page), len(page))
        real = C.addressof(buf)
        pointers = []

        def use(offset, pointer):
            pointers.append(offset)
            struct.pack_into("<Q", buf, offset, real + pointer - BASE if pointer else 0)

        if header_ok:
            use(start, name)
            use(start + 16, vec)
            use(start + 32, BASE + 221)
            if vectors_ok:
                for i, (p, length) in enumerate(entries):
                    use(array + 16 * i, BASE + p)
        got = sem.syscall(libc, nr, pair[fd], real + start if header else 0, TAG | flags)
        actual = bytearray(buf.raw)
        for p in pointers:
            actual[p:p + 8] = page[p:p + 8]
        require(got == rc and actual == expected,
                f"Linux {nr} fd {fd} lengths {lengths} flags {flags} count {count} got {got} expected {rc}")
    args = TAG | fd, header, TAG | flags, MASK, TAG | 3, BASE + 5
    epwait.frame_check(ns, nr, args, page, expected, ctx, rc)


def exercise(ns, slot, libc=None):
    pair = allocate(ns, slot=slot, linux=libc)
    linux = (libc, pair) if libc else None
    try:
        for fd in (0, 1):
            peer = 1 - fd
            for nr in (SENDMSG, RECVMSG):
                vector(ns, slot, nr, fd, (), header=0, linux=linux)
                vector(ns, slot, nr, fd, (), count=1025, linux=linux)
                vector(ns, slot, nr, fd, (1,), vec=0, linux=linux)
                vector(ns, slot, nr, fd, (), name=BASE + 231, capacity=LOW, linux=linux)
            vector(ns, slot, SENDMSG, fd, (1,), name=BASE + 231, linux=linux)
            vector(ns, slot, SENDMSG, fd, (), linux=linux)
            vector(ns, slot, RECVMSG, peer, (), linux=linux)
            for length in (1, 5, 11, 47, 135, 700):
                vector(ns, slot, SENDMSG, fd, (length, 0, length), flags=NOSIGNAL, linux=linux)
                vector(ns, slot, RECVMSG, peer, (1, 0, length), name=BASE + 231,
                       ancillary=32, flags=PEEK | DONTWAIT, linux=linux)
                vector(ns, slot, RECVMSG, peer, (0, 1), linux=linux)
                vector(ns, slot, RECVMSG, peer, (length, length), name=BASE + 231, linux=linux)
                vector(ns, slot, RECVMSG, peer, (1,), flags=DONTWAIT, linux=linux)
            shut.shutdown(ns, slot, fd, 1, linux)
            vector(ns, slot, RECVMSG, peer, (3,), name=BASE + 231, linux=linux)
            vector(ns, slot, SENDMSG, fd, (1,), flags=NOSIGNAL, linux=linux)
    finally:
        if pair:
            os.close(pair[1])
            os.close(pair[0])


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        exercise(ns, slot)
        allocate(ns, slot=slot)
        for nr in (SENDMSG, RECVMSG):
            for pos in range(PAGE - 56, PAGE + 1):
                vector(ns, slot, nr, 0, (), header=BASE + pos)
            for pos in range(PAGE - 17, PAGE + 1):
                vector(ns, slot, nr, 0, (0,), vec=BASE + pos)
        vector(ns, slot, SENDMSG, 0, (1,), ancillary=8)
        vector(ns, slot, SENDMSG, 0, (1,), flags=1)
        vector(ns, slot, SENDMSG, 0, (3, 8), offset=PAGE - 15)
        vector(ns, slot, SENDMSG, 0, (5, 7))
        vector(ns, slot, RECVMSG, 1, (3, 8), offset=PAGE - 15)
        vector(ns, slot, RECVMSG, 1, (5, 7))
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for slot in (0, 1):
        exercise(ns, slot, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<ii", page, 101, 0, 1)

    def words(pos, *values):
        for i, value in enumerate(values):
            at = pos + i * 8
            code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
            struct.pack_into("<Q", page, at, value)

    words(139, 0, 0, BASE + 301, 2, 0, 0, 0)
    words(213, BASE + 590, 5, BASE + 361, 2, BASE + 604, 16, 0x5555)
    words(301, BASE, 5, BASE + 8, 4)
    words(361, BASE + 477, 3, BASE + 497, 7)
    page[477:480], page[497:503] = b"alp", b"habeta"
    struct.pack_into("<I", page, 221, 0)
    struct.pack_into("<QI", page, 253, 0, 0)
    calls = [
        (RECVMSG, (0, 0, 0), -9), (87, (BASE,), 0),
        (PAIR, (1, 1 | event.NONBLOCK, 0, BASE + 101), 0),
        (SENDMSG, (0, 0, 0), -14),
        (SENDMSG | TAG, (TAG, BASE + 139, NOSIGNAL | TAG), 9),
        (RECVMSG, (1, BASE + 213, PEEK), 9),
        (RECVMSG, (1, BASE + 213, DONTWAIT), 9),
        (RECVMSG, (1, BASE + 213, 0), -11),
        (shut.SHUTDOWN, (0, 1), 0),
        (RECVMSG, (1, BASE + 213, 0), 0),
        (SENDMSG, (0, BASE + 139, NOSIGNAL), -32),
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
    (output / "socket_vectors-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

