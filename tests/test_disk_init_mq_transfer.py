#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare POSIX queue priorities, FIFO order, errors and timeouts with Linux."""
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
import test_disk_init_mq_attributes as parent
from test_disk_init_credential_guest import check
from build_disk_init_mq_transfer import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SEND, RECEIVE = 242, 243
OPEN, UNLINK, ATTR = parent.OPEN, parent.UNLINK, parent.ATTR
RDWR, MODE, CREATE, NONBLOCK = parent.RDWR, parent.MODE, parent.CREATE, parent.NONBLOCK
PAGE, START, STRIDE = 4096, 320, 344
mq = parent.parent
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, SEND, RECEIVE}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def transaction(ns, slot, nr, length, priority=0, *, fd=0, pointer=BASE + 171,
                priority_ptr=BASE + 61, timeout=None, time_ptr=BASE + 17,
                seed=11, target=None, bad_fd=False, clear_notify=False):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    base = event.data_at(slot + 1)
    limit, size, depth, _, serial = struct.unpack_from("<5Q", ctx, base)
    send = nr == SEND
    if timeout is None:
        time_ptr = 0
    elif epwait.mapped(time_ptr, 16):
        struct.pack_into("<QQ", page, time_ptr - BASE, *timeout)
    if send and epwait.mapped(pointer, length):
        page[pointer - BASE:pointer - BASE + length] = bytes((seed + 7 * x) & 255 for x in range(length))
    expected = page.copy()
    pointers = [base + START + i * STRIDE for i in range(limit)]
    records = [(*struct.unpack_from("<3Q", ctx, at), at) for at in pointers]
    active = [(p, s, l, at) for s, l, p, at in records if s]
    require(len(active) == depth, "inconsistent queue depth")
    rc = 0
    if timeout is not None and not epwait.mapped(time_ptr, 16):
        rc = -14
    elif timeout is not None and (timeout[0] >> 63 or timeout[1] >= 1_000_000_000):
        rc = -22
    elif send and priority >= 32768:
        rc = -22
    elif bad_fd:
        rc = -9
    elif (send and length > size) or (not send and length < size):
        rc = -90
    elif send and length and not epwait.mapped(pointer, length):
        rc = -14
    elif depth == (limit if send else 0):
        flags, = struct.unpack_from("<Q", ctx, event.STATUS + 8 * fd)
        rc = -11 if flags & NONBLOCK else -110 if timeout == (0, 0) else -95
    elif send and serial == MASK:
        rc = -75
    elif send:
        at = next(at for s, _, _, at in records if not s)
        if clear_notify and not depth:
            struct.pack_into("<Q", ctx, base + 304, 0)
        struct.pack_into("<Q", ctx, base + 16, depth + 1)
        struct.pack_into("<Q", ctx, base + 32, serial + 1)
        struct.pack_into("<3Q", ctx, at, serial + 1, length, priority)
        if length:
            pos = pointer - BASE
            ctx[at + 24:at + 24 + length] = page[pos:pos + length]
    else:
        value, _, amount, at = max(active, key=lambda item: (item[0], -item[1]))
        struct.pack_into("<Q", ctx, at, 0)
        struct.pack_into("<Q", ctx, base + 16, depth - 1)
        if depth == 1:
            struct.pack_into("<Q", ctx, base + 32, 0)
        if priority_ptr and not epwait.mapped(priority_ptr, 4):
            rc = -14
        else:
            if priority_ptr:
                struct.pack_into("<I", expected, priority_ptr - BASE, value)
            if amount and not epwait.mapped(pointer, amount):
                rc = -14
            else:
                rc = amount
                if amount:
                    pos = pointer - BASE
                    expected[pos:pos + amount] = ctx[at + 24:at + 24 + amount]

    def args(base_address):
        def user(ptr):
            return ptr if ptr < BASE else base_address + ptr - BASE
        return user(pointer), length, TAG | priority if send else user(priority_ptr), user(time_ptr)

    if target:
        libc, descriptor = target
        require(rc not in (-95, -75), "Linux transfer scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, nr, descriptor, *args(C.addressof(buf)))
        require(got == rc and buf.raw == expected,
                f"Linux {nr} depth {depth} length {length} priority {priority} got {got} wanted {rc}")
    sem.frame_check(ns, nr, (TAG | fd, *args(BASE)), page, expected, ctx, rc)


def exercise(ns, libc=None):
    for slot, limits in itertools.product((0, 1), ((1, 1), (4, 19), (10, 320))):
        maximum, width = limits
        mq.prepare(ns, (slot,))
        name = mq.unique_name()
        handles = []
        try:
            handles.append(mq.open_queue(ns, name, CREATE | mq.EXCL | RDWR | NONBLOCK,
                                         0, attr=limits, slot=slot, libc=libc))
            handles.append(mq.open_queue(ns, name, RDWR | NONBLOCK, 1, slot=slot, libc=libc))

            def step(nr, size, priority=0, fd=0, **kwargs):
                transaction(ns, slot, nr, size, priority, fd=fd, target=handles[fd], **kwargs)

            def inspect(count):
                mask = (65 if count else 0) | (260 if count < maximum else 0)
                for fd, target in enumerate(handles):
                    parent.attributes(ns, fd, (*limits, count), target=target)
                    mq.readiness(ns, fd, mask, target)

            inspect(0)
            for nr in (SEND, RECEIVE):
                invalid = (libc, -1) if libc else None
                transaction(ns, slot, nr, width, fd=LOW, target=invalid, bad_fd=True)
                step(nr, width, timeout=(0, 0), time_ptr=1)
                for deadline in ((MASK, 0), (0, 1_000_000_000), (1, MASK)):
                    step(nr, width, timeout=deadline)
            step(RECEIVE, width - 1)
            step(RECEIVE, width)
            step(SEND, width + 1)
            step(SEND, 1, 32768)
            step(SEND, 1, LOW)
            step(SEND, 1, pointer=0)
            step(SEND, 0, 0, pointer=0)
            inspect(1)
            step(RECEIVE, width, fd=1, pointer=0, priority_ptr=0)
            parent.attributes(ns, 1, (*limits, 0), flags=0, target=handles[1])
            step(RECEIVE, width, fd=1, timeout=(0, 0))
            for i in range(maximum):
                prio = (0, 32767, 4, 32767, 17, 1, 4, 4, 12, 19)[i]
                step(SEND, max(1, width - i), prio, seed=37 + i, timeout=(0, 0))
                inspect(i + 1)
            step(SEND, 1, pointer=0)
            step(SEND, 1)
            step(SEND, 1, fd=1, timeout=(0, 0))
            step(RECEIVE, width - 1, fd=1)
            step(RECEIVE, width, fd=1, timeout=(0, 0))
            step(SEND, width, 32767, seed=193)
            mq.unlink(ns, name, slot=slot, libc=libc)
            for i in range(maximum):
                step(RECEIVE, width + 1, fd=1, timeout=(0, 0))
                inspect(maximum - i - 1)
            for buf, out in ((0, BASE + 61), (BASE + 171, 1), (BASE + 171, BASE + 171)):
                step(SEND, width, 13)
                step(RECEIVE, width, pointer=buf, priority_ptr=out)
                inspect(0)
        finally:
            mq.cleanup(libc, name, handles)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    mq.prepare(ns, (0,))
    mq.open_queue(ns, b"queue", CREATE | RDWR, 0, attr=(2, 320))
    transaction(ns, 0, RECEIVE, 320)
    for size in (1, 2, 319, 320):
        end = BASE + PAGE - size
        transaction(ns, 0, SEND, size, 37, pointer=end + 1)
        transaction(ns, 0, SEND, size, 37, pointer=end)
        transaction(ns, 0, RECEIVE, 320, pointer=end)
        transaction(ns, 0, SEND, size, 33, timeout=(0, 0), time_ptr=BASE + 4080)
        transaction(ns, 0, RECEIVE, 320, pointer=end + 1)
    transaction(ns, 0, SEND, 8, 2, timeout=(0, 0), time_ptr=BASE + 4081)
    transaction(ns, 0, SEND, 3, 3)
    transaction(ns, 0, RECEIVE, 320, priority_ptr=BASE + 4093)
    struct.pack_into("<Q", ns.ctx, event.data_at(1) + 32, MASK)
    transaction(ns, 0, SEND, 1)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for offset, value in ((136, 3), (144, 32), (160, 0), (168, 0)):
        code.append(f"movq ${value}, {BASE + offset:#x}")
        struct.pack_into("<Q", page, offset, value)
    for at, mask in ((201, 65), (211, 325), (221, 260)):
        code.extend(["movabs $0x14500000000, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<iHH", page, at, 0, 325, mask)
    struct.pack_into("<8Q", page, 241, NONBLOCK, 3, 32, 3, 0, 0, 0, 0)
    for at, text, prio in ((321, b"beta", 99), (371, b"alpha", 99), (421, b"alpha", 1)):
        page[at:at + len(text)] = text
        struct.pack_into("<I", page, at + 37, prio)
    calls = [
        (SEND, (0, BASE, 1, 0, 0), -9), (87, (BASE,), 0),
        (OPEN, (BASE, CREATE | RDWR | NONBLOCK, MODE, BASE + 128), 0),
        (OPEN, (BASE, RDWR, 0, 0), 1), (RECEIVE, (1, BASE, 32, 0, BASE + 160), -110),
        (SEND | TAG, (TAG, BASE, 5, TAG | 1, 0), 0),
        (SEND, (0, BASE + 8, 4, 99, 0), 0), (SEND, (0, BASE, 5, 99, 0), 0),
        (SEND, (0, BASE, 1, 0, 0), -11), (ATTR, (0, 0, BASE + 241), 0),
        (7, (BASE + 201, 1, 0), 1), (UNLINK, (BASE,), 0),
        (RECEIVE, (1, BASE + 321, 32, BASE + 358, 0), 4),
        (7, (BASE + 211, 1, 0), 1), (RECEIVE, (0, BASE + 371, 64, BASE + 408, 0), 5),
        (RECEIVE, (0, BASE + 421, 32, BASE + 458, 0), 5),
        (7, (BASE + 221, 1, 0), 1), (SEND, (0, 0, 0, 1, 0), 0),
        (RECEIVE, (0, 0, 32, 0, 0), 0), (RECEIVE, (0, BASE, 32, 0, 0), -11),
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
    (output / "mq_transfer-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

