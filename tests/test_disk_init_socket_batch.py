#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux stream message batches and deferred socket errors."""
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
import test_disk_init_socket_vectors as parent
from test_disk_init_credential_guest import check
from build_disk_init_socket_batch import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SEND, RECV = 307, 299
NOWAIT, WAITFORONE, PEEK, NOSIGNAL = 64, 65536, 2, 16384
PAIR, allocate = parent.PAIR, parent.allocate
CAP, PAGE = 2016, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, SEND, RECV}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def batch(ns, slot, nr, fd, lengths, *, flags=0, bad=None, timeout=0, at=37, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    read = nr == RECV
    positions, offset = [], 677
    for i, n in enumerate(lengths):
        header = at + 64 * i
        iov = 491 + 16 * i
        if header + 56 <= PAGE:
            struct.pack_into("<QQQQQQQ", page, header, 0, 0, 0 if bad == i else BASE + iov,
                             1, 0, 0, 0xaaaa)
        struct.pack_into("<2Q", page, iov, BASE + offset, n)
        positions.append(offset)
        if not read:
            page[offset:offset + n] = bytes((31 * i + j) % 256 for j in range(n))
        offset += n + 7
    expected = page.copy()
    side = fd if read else 1 - fd
    start = event.data_at(slot + 1)
    error = start + 28 + 16 * fd
    field = start + side * 8
    used, = struct.unpack_from("<Q", ctx, field)
    data = start + 64 + side * CAP
    rc = 0
    if read and timeout:
        rc = -95
    elif read and ctx[error]:
        rc, ctx[error] = -ctx[error], 0
    else:
        for i, (n, p) in enumerate(zip(lengths, positions, strict=True)):
            header = at + 64 * i
            amount = min(n, used if read else CAP - used)
            failure = 0
            if header + 56 > PAGE or bad == i:
                failure = -14
            elif (read and not used) or (not read and n and used == CAP):
                failure = -11
            else:
                if read:
                    expected[p:p + amount] = ctx[data:data + amount]
                    if not flags & PEEK:
                        ctx[data:data + used - amount] = ctx[data + amount:data + used]
                        used -= amount
                    struct.pack_into("<I", expected, header + 48, 0)
                else:
                    ctx[data + used:data + used + amount] = page[p:p + amount]
                    used += amount
                if header + 60 > PAGE:
                    failure = -14
            if failure:
                if not i:
                    rc = failure
                elif read and failure != -11:
                    ctx[error] = -failure
                break
            struct.pack_into("<I", expected, header + 56, amount)
            rc += 1
            if not read and amount < n:
                break
        struct.pack_into("<Q", ctx, field, used)
    if linux:
        libc, pair = linux
        require(not timeout and at + 64 * len(lengths) <= PAGE and offset <= PAGE,
                "Linux batch span")
        buf = C.create_string_buffer(bytes(page), len(page))
        real = C.addressof(buf)
        pointers = []
        for i, p in enumerate(positions):
            vec = 491 + 16 * i
            address = at + 64 * i + 16
            struct.pack_into("<Q", buf, address, 0 if bad == i else real + vec)
            struct.pack_into("<Q", buf, vec, real + p)
            pointers.extend((address, vec))
        got = sem.syscall(libc, nr, pair[fd], real + at, TAG | len(lengths), TAG | flags, 0)
        actual = bytearray(buf.raw)
        for p in pointers:
            actual[p:p + 8] = page[p:p + 8]
        require(got == rc and actual == expected,
                f"Linux {nr} lengths {lengths} flags {flags} bad {bad} got {got} wanted {rc}")
    args = TAG | fd, BASE + at, TAG | len(lengths), TAG | flags, timeout, MASK
    epwait.frame_check(ns, nr, args, page, expected, ctx, rc)


def pending(ns, slot, fd, *, retrieve=False, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    at = event.data_at(slot + 1) + 28 + 16 * fd
    code = ctx[at]
    if retrieve:
        struct.pack_into("<I", page, 13, 8)
        expected = page.copy()
        struct.pack_into("<I", expected, 13, 4)
        struct.pack_into("<I", expected, 23, code)
        ctx[at] = 0
        if linux:
            libc, pair = linux
            buf = C.create_string_buffer(bytes(page), len(page))
            got = sem.syscall(libc, 55, pair[fd], 1, 4, C.addressof(buf) + 23, C.addressof(buf) + 13)
            require(got == 0 and buf.raw == expected, "Linux SO_ERROR")
        sem.frame_check(ns, 55, (TAG | fd, 1, 4, BASE + 23, BASE + 13), page, expected, ctx, 0)
    else:
        struct.pack_into("<iHH", page, 17, fd, 0, 0xffff)
        expected = page.copy()
        struct.pack_into("<H", expected, 23, 8 if code else 0)
        if linux:
            libc, pair = linux
            raw = struct.pack("<iHH", pair[fd], 0, 0xffff)
            buf = C.create_string_buffer(raw, 8)
            got = sem.syscall(libc, 7, C.addressof(buf), 1, 0)
            require(got == int(bool(code)) and buf.raw[6:] == expected[23:25], "Linux POLLERR")
        sem.frame_check(ns, 7, (BASE + 17, 1, 0, MASK), page, expected, ctx, int(bool(code)))


def exercise(ns, slot, libc=None):
    pair = allocate(ns, slot=slot, linux=libc)
    linux = (libc, pair) if pair else None
    try:
        for fd in (0, 1):
            peer = 1 - fd

            def send(lengths, **kwargs):
                batch(ns, slot, SEND, fd, lengths, linux=linux, **kwargs)

            def recv(lengths, **kwargs):
                batch(ns, slot, RECV, peer, lengths, linux=linux, **kwargs)

            send(())
            recv(())
            recv((1,), flags=NOWAIT)
            send((1,), bad=0)
            recv((1,), bad=0)
            for n in (1, 5, 17, 101, 501):
                send((n, 0, n + 3), flags=NOSIGNAL)
                recv((1, n, n + 5), flags=PEEK)
                recv((n + 1, n + 3, 1), flags=WAITFORONE)
                recv((1,), flags=NOWAIT)
            send((8, 7, 5), bad=1)
            recv((9,))
            for retrieve in (True, False):
                send((3, 7))
                recv((3, 8, 1), bad=1)
                pending(ns, slot, peer, linux=linux)
                if retrieve:
                    pending(ns, slot, peer, retrieve=True, linux=linux)
                else:
                    recv((8,))
                pending(ns, slot, peer, linux=linux)
                pending(ns, slot, peer, retrieve=True, linux=linux)
                recv((8,))
    finally:
        if pair:
            os.close(pair[1])
            os.close(pair[0])


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        exercise(ns, slot)
        allocate(ns, slot=slot)
        batch(ns, slot, RECV, 1, (1,), timeout=BASE + 9)
        batch(ns, slot, SEND, 0, (CAP - 1, 4, 0))
        batch(ns, slot, RECV, 1, (CAP, 1))
        for pos in range(PAGE - 64, PAGE + 1):
            batch(ns, slot, SEND, 0, (2,), at=pos)
            batch(ns, slot, RECV, 1, (2,), at=pos)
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

    def word(at, value):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)

    def entry(at, vec, payload, size, result, bad=False):
        for i, value in enumerate((0, 0, 0 if bad else BASE + vec, 1, 0, 0, 0, MASK)):
            word(at + i * 8, value)
        word(vec, BASE + payload)
        word(vec + 8, size)
        if result is not None:
            struct.pack_into("<I", page, at + 56, result)

    entry(121, 591, 0, 5, 5)
    entry(185, 607, 8, 4, 4)
    entry(257, 623, 701, 5, 5)
    entry(321, 639, 711, 8, 4)
    entry(401, 655, 731, 5, 5)
    entry(465, 671, 751, 4, None, bad=True)
    word(771, 4)
    struct.pack_into("<I", page, 781, 14)
    page[701:706], page[711:715], page[731:736] = b"alpha", b"beta", b"alpha"
    calls = [
        (87, (BASE,), 0), (PAIR, (1, 1 | event.NONBLOCK, 0, BASE + 101), 0),
        (RECV, (1, BASE + 257, 2, NOWAIT, 0), -11),
        (SEND | TAG, (TAG, BASE + 121, TAG | 2, NOSIGNAL), 2),
        (RECV, (1, BASE + 257, 2, WAITFORONE, 0), 2),
        (SEND, (0, BASE + 121, 2, 0), 2),
        (RECV, (1, BASE + 401, 2, 0, 0), 1),
        (55, (1, 1, 4, BASE + 781, BASE + 771), 0),
        (RECV, (1, BASE + 321, 1, 0, 0), 1),
        (RECV, (1, BASE + 321, 1, 0, 0), -11),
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
    (output / "socket_batch-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

