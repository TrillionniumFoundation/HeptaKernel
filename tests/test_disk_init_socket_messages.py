#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux sendto and recvfrom on AF_UNIX stream pairs."""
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
import test_disk_init_socket_shutdown as parent
from test_disk_init_credential_guest import check
from build_disk_init_socket_messages import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SEND, RECV = 44, 45
DONTWAIT, NOSIGNAL, PEEK = 64, 16384, 2
PAIR, allocate = parent.PAIR, parent.allocate
CAP, PAGE = 2016, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, SEND, RECV}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def message(ns, slot, nr, fd, n, *, flags=0, offset=101, addr=0, arg=0,
            capacity=32, seed=19, linux=None):
    read = nr == RECV
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    ptr = BASE + offset
    if read and epwait.mapped(arg, 4):
        struct.pack_into("<I", page, arg - BASE, capacity)
    if not read and epwait.mapped(ptr, n):
        page[offset:offset + n] = bytes((seed + i * 7) % 256 for i in range(n))
    expected = page.copy()
    queue_id = fd if read else 1 - fd
    base = event.data_at(slot + 1)
    at = base + 8 * queue_id
    data = base + 64 + CAP * queue_id
    count, = struct.unpack_from("<Q", ctx, at)
    status, = struct.unpack_from("<Q", ctx, event.STATUS + 8 * fd)
    fast = bool(flags & DONTWAIT or status & event.NONBLOCK)
    closed = bool(ctx[base + 16] & (1 << queue_id))
    amount = min(n, count if read else CAP - count)
    if not read and addr and (arg & LOW):
        rc = -22 if (arg & LOW) > 128 else (-106 if epwait.mapped(addr, arg & LOW) else -14)
    elif flags & ~(DONTWAIT | (PEEK if read else NOSIGNAL)):
        rc = -95
    elif closed and not read:
        rc = -32 if flags & NOSIGNAL else -95
    elif (read and not closed and not count) or (not read and n and count == CAP):
        rc = -11 if fast else -95
    elif amount and not epwait.mapped(ptr, amount):
        rc = -14
    else:
        rc = amount
        if read:
            if amount:
                expected[offset:offset + amount] = ctx[data:data + amount]
            if not flags & PEEK:
                ctx[data:data + count - amount] = ctx[data + amount:data + count]
                count -= amount
            if addr:
                if not epwait.mapped(arg, 4):
                    rc = -14
                elif expected[arg - BASE + 3] & 128:
                    rc = -22
                else:
                    struct.pack_into("<I", expected, arg - BASE, 0)
        else:
            ctx[data + count:data + count + amount] = page[offset:offset + amount]
            count += amount
        struct.pack_into("<Q", ctx, at, count)
    if linux:
        libc, pair = linux
        require(rc != -95 and epwait.mapped(ptr, n), "Linux transfer span")
        require(not addr or epwait.mapped(addr, 128), "Linux address span")
        require(not read or not arg or epwait.mapped(arg, 4), "Linux length span")
        buf = C.create_string_buffer(bytes(page), len(page))
        real = C.addressof(buf)
        target = real + addr - BASE if addr else 0
        length = real + arg - BASE if read and arg else arg
        got = sem.syscall(libc, nr, pair[fd], real + offset, n, TAG | flags, target, length)
        require(got == rc and buf.raw == expected,
                f"Linux {nr} {fd} {n} flags {flags} addr {addr} arg {arg} got {got} expected {rc}")
    args = TAG | fd, ptr, n, TAG | flags, addr, arg
    epwait.frame_check(ns, nr, args, page, expected, ctx, rc)


def exercise(ns, slot, flags, libc=None):
    pair = allocate(ns, slot=slot, flags=flags, linux=libc)
    linux = (libc, pair) if libc else None

    def io(nr, fd, n, **kwargs):
        message(ns, slot, nr, fd, n, linux=linux, **kwargs)

    try:
        for fd in (0, 1):
            peer = 1 - fd
            addr, length = BASE + 3, BASE + 39
            io(RECV, peer, 1, flags=DONTWAIT)
            io(RECV, peer, 0, flags=DONTWAIT, addr=addr, arg=length)
            for capacity in (0, 1, 2, 128, 129, LOW):
                io(SEND, fd, 0, flags=NOSIGNAL, addr=addr, arg=TAG | capacity)
            for amount in (1, 7, 33, 128, 519):
                io(SEND, fd, amount, flags=DONTWAIT | NOSIGNAL, arg=LOW)
                io(RECV, peer, 0, flags=PEEK, addr=addr, arg=length)
                io(RECV, peer, amount + 1, flags=PEEK | DONTWAIT, addr=addr, arg=length)
                io(RECV, peer, 3, flags=PEEK)
                io(RECV, peer, amount + 1, addr=addr, arg=length)
                io(RECV, peer, 1, flags=DONTWAIT)
            for mode in (0, PEEK):
                for arg, capacity in ((length, 4), (length, LOW), (0, 0)):
                    io(SEND, fd, 8)
                    io(RECV, peer, 3, flags=mode, addr=addr, arg=arg, capacity=capacity)
                    io(RECV, peer, 8, flags=DONTWAIT)
            io(SEND, fd, 9, seed=1)
            io(RECV, peer, 9, addr=addr, arg=BASE + 101)
            parent.shutdown(ns, slot, fd, 1, linux)
            io(RECV, peer, 8, flags=PEEK, addr=addr, arg=length)
            io(SEND, fd, 0, flags=NOSIGNAL)
            io(SEND, fd, 1, flags=NOSIGNAL | DONTWAIT)
    finally:
        if pair:
            os.close(pair[1])
            os.close(pair[0])


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot, flags in itertools.product((0, 1), (0, event.NONBLOCK)):
        exercise(ns, slot, flags)
        allocate(ns, slot=slot, flags=flags)
        for fd in (0, 1):
            peer = 1 - fd
            message(ns, slot, RECV, peer, 1)
            message(ns, slot, RECV, peer, 1, flags=1)
            message(ns, slot, SEND, fd, 1, flags=PEEK)
            message(ns, slot, SEND, fd, 4, addr=BASE + PAGE - 2, arg=3)
            message(ns, slot, SEND, fd, CAP - 2)
            message(ns, slot, SEND, fd, 4)
            message(ns, slot, SEND, fd, 1, flags=DONTWAIT)
            for offset in range(PAGE - 7, PAGE + 1):
                message(ns, slot, RECV, peer, 6, flags=PEEK, offset=offset)
                message(ns, slot, RECV, peer, 6, flags=PEEK, addr=1, arg=BASE + offset)
            message(ns, slot, RECV, peer, CAP)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for slot, flags in itertools.product((0, 1), (0, event.NONBLOCK)):
        exercise(ns, slot, flags, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<ii", page, 101, 0, 1)
    page[121:124], page[131:136], page[141:145] = b"alp", b"alpha", b"beta"
    code.append(f"movl $16, {BASE + 159:#x}")
    struct.pack_into("<I", page, 159, 0)
    calls = [
        (SEND, (0, BASE, 5, 0, 0, 0), -9), (87, (BASE,), 0),
        (PAIR, (1, 1, 0, BASE + 101), 0),
        (RECV, (1, BASE + 121, 3, DONTWAIT, 0, 0), -11),
        (SEND, (0, BASE, 5, 0, BASE, 2), -106),
        (SEND | TAG, (TAG, BASE, 5, NOSIGNAL | TAG, 0, 0), 5),
        (RECV, (1, BASE + 121, 3, PEEK, BASE + 171, BASE + 159), 3),
        (RECV, (1, BASE + 131, 12, 0, 0, 0), 5),
        (RECV, (1, BASE + 141, 4, DONTWAIT, 0, 0), -11),
        (SEND, (1, BASE + 8, 4, 0, 0, 0), 4),
        (RECV, (0, BASE + 141, 4, 0, BASE + 171, 0), -14),
        (RECV, (0, BASE + 141, 4, DONTWAIT, 0, 0), -11),
        (parent.SHUTDOWN, (0, 1), 0), (SEND, (0, BASE, 3, NOSIGNAL, 0, 0), -32),
        (RECV, (1, BASE, 7, PEEK, 0, 0), 0), (436, (0, 1, 0), 0),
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
    (output / "socket_messages-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

