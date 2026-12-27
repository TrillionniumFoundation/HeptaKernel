#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check Linux AF_UNIX stream half-close behavior."""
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
import test_disk_init_socket_names as parent
from test_disk_init_credential_guest import check
from build_disk_init_socket_shutdown import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SHUTDOWN, READ, WRITE = 48, 0, 1
PAIR, allocate = parent.PAIR, parent.allocate
stream = parent.parent.stream
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, SHUTDOWN}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def shutdown(ns, slot, fd, how, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    if fd not in (0, 1):
        rc = -9
    elif how not in (0, 1, 2):
        rc = -22
    else:
        rc = 0
        at = event.data_at(slot + 1) + 16
        ctx[at] |= (1 << fd, 1 << (1 - fd), 3)[how]
    if linux:
        libc, pair = linux
        target = pair[fd] if fd in (0, 1) else -1
        got = sem.syscall(libc, SHUTDOWN, target, TAG | how)
        require(got == rc, f"Linux shutdown {fd} {how} got {got} expected {rc}")
    sem.frame_check(ns, SHUTDOWN, (TAG | fd, TAG | how, MASK, MASK), page, page.copy(), ctx, rc)


def poll(ns, slot, interest, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    expected = page.copy()
    left, right, closed = struct.unpack_from("<QQQ", ctx, event.data_at(slot + 1))
    answers = []
    for i, pending in enumerate((left, right)):
        mask = 772 | (65 if pending else 0) | (8257 if closed & (1 << i) else 0)
        answers.append((mask & interest) | (16 if closed == 3 else 0))
        struct.pack_into("<iHH", page, 1 + 8 * i, i, interest, 0xffff)
        struct.pack_into("<iHH", expected, 1 + 8 * i, i, interest, answers[i])
    rc = sum(bool(x) for x in answers)
    if linux:
        libc, pair = linux
        raw = b"".join(struct.pack("<iHH", fd, interest, 0xffff) for fd in pair)
        output = C.create_string_buffer(raw, 16)
        got = sem.syscall(libc, 7, C.addressof(output), 2, 0)
        results = [struct.unpack_from("<H", output.raw, 6 + 8 * i)[0] for i in (0, 1)]
        require(rc == got and results == answers, f"Linux poll {closed} {results} vs {answers}")
    sem.frame_check(ns, 7, (BASE + 1, 2, 0, MASK), page, expected, ctx, rc)


def empty_read(ns, slot, fd, linux=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    closed = ctx[event.data_at(slot + 1) + 16]
    rc = 0 if closed & (1 << fd) else -11
    if linux:
        libc, pair = linux
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, READ, pair[fd], C.addressof(buf), 8)
        require(rc == got and buf.raw == page, "Linux read after shutdown")
    sem.frame_check(ns, READ, (TAG | fd, BASE, 8, MASK), page, page.copy(), ctx, rc)


def matrix(ns, libc=None):
    for slot, first, action, second, again in itertools.product((0, 1), (0, 1), range(3),
                                                                (0, 1), range(3)):
        pair = allocate(ns, slot=slot, linux=libc)
        linux = (libc, pair) if pair else None
        try:
            shutdown(ns, slot, 0, 3, linux)
            shutdown(ns, slot, 1, LOW, linux)
            shutdown(ns, slot, LOW, 3, linux)
            for fd in (0, 1):
                stream(ns, WRITE, fd, 13 + fd, slot=slot, linux=linux)
            shutdown(ns, slot, first, action, linux)
            poll(ns, slot, 9029, linux)
            for fd in (0, 1):
                stream(ns, READ, fd, 17, slot=slot, linux=linux)
                empty_read(ns, slot, fd, linux)
            for interest in (0, 65, 8192, 9029):
                poll(ns, slot, interest, linux)
            closed = ns.ctx[event.data_at(slot + 1) + 16]
            for fd in (0, 1):
                if not closed & (1 << fd):
                    stream(ns, WRITE, 1 - fd, 7, slot=slot, linux=linux)
                    stream(ns, READ, fd, 8, slot=slot, linux=linux)
            shutdown(ns, slot, second, again, linux)
            shutdown(ns, slot, second, again, linux)
            for interest in (0, 65, 8192, 9029):
                poll(ns, slot, interest, linux)
            for fd in (0, 1):
                empty_read(ns, slot, fd, linux)
        finally:
            if pair:
                os.close(pair[1])
                os.close(pair[0])


def host_checks(path):
    ns = create.sx.namespace(path)
    matrix(ns)
    page = bytearray(frames.PAGE)
    for fd in (0, 1):
        allocate(ns)
        shutdown(ns, 0, fd, 1)
        sem.frame_check(ns, WRITE, (fd, BASE, 1, MASK), page, page.copy(), bytearray(ns.ctx), -95)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    matrix(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<ii", page, 101, 0, 1)
    page[131:136], page[141:145] = b"alpha", b"beta"
    calls = [
        (SHUTDOWN, (0, 0), -9), (87, (BASE,), 0),
        (PAIR, (1, 1 | event.NONBLOCK, 0, BASE + 101), 0), (32, (0,), 2),
        (SHUTDOWN, (2, 3), -22), (WRITE, (0, BASE, 5), 5),
        (SHUTDOWN | TAG, (TAG | 2, TAG | 1), 0), (3, (2,), 0),
        (READ, (1, BASE + 131, 8), 5), (READ, (1, BASE + 121, 8), 0),
        (WRITE, (0, BASE, 1), -95), (READ, (0, BASE + 141, 4), -11),
        (WRITE, (1, BASE + 8, 4), 4), (READ, (0, BASE + 141, 4), 4),
        (SHUTDOWN, (1, 0), 0), (SHUTDOWN, (0, 0), 0), (READ, (0, BASE, 4), 0),
        (SHUTDOWN, (0, 2), 0), (7, (BASE + 177, 2, 0), 2), (436, (0, 1, 0), 0),
    ]
    for fd in (0, 1):
        offset = 177 + 8 * fd
        entry = fd | (9029 << 32)
        code.extend([f"movabs ${entry:#x}, %rax", f"movq %rax, {BASE + offset:#x}"])
        struct.pack_into("<iHH", page, offset, fd, 9029, 9029 | 16)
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
    (output / "socket_shutdown-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

