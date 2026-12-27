#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the AF_UNIX connect, accept and bidirectional I/O path with Linux."""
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
import test_disk_init_socket_accept as parent
import test_disk_init_socket_bind as bind
from test_disk_init_credential_guest import check
from build_disk_init_socket_connect import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CONNECT, ACCEPT, ACCEPT4 = 42, parent.ACCEPT, parent.ACCEPT4
SOCKET, BIND, LISTEN = parent.SOCKET, parent.BIND, parent.LISTEN
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
MARKER, CAP = 0x56000000, 1888
UNNAMED = b"\x01\x00"
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, CONNECT}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def serve(ns, fd, target=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    struct.pack_into("<Q", ctx, event.data_at(fd + 1) + 48, 2)
    if target:
        libc, descriptor = target
        require(sem.syscall(libc, LISTEN, descriptor, 1) == 0, "Linux listen")
    sem.frame_check(ns, LISTEN, (TAG | fd, 1, MASK, MASK), page, page.copy(), ctx, 0)


def connect(ns, fd, name, rc, target=None, *, ptr=BASE + 71):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    if epwait.mapped(ptr, len(name)):
        page[ptr - BASE:ptr - BASE + len(name)] = name
    if not rc:
        start = event.data_at(fd + 1)
        generation, = struct.unpack_from("<Q", ctx, event.data_at(2 - fd) - 16)
        struct.pack_into("<Q", ctx, start + 56, generation)
        struct.pack_into("<Q", ctx, start + 3968, len(name))
        ctx[start + 3976:start + 3976 + len(name)] = name
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * fd, MARKER)
    if target:
        libc, descriptor = target
        raw = C.create_string_buffer(name, len(name))
        got = sem.syscall(libc, CONNECT, descriptor, C.addressof(raw) if ptr else 0, TAG | len(name))
        require(got == rc and raw.raw == name, f"Linux connect got {got} wanted {rc}")
    args = TAG | fd, ptr, TAG | len(name), MASK
    sem.frame_check(ns, CONNECT, args, page, page.copy(), ctx, rc)


def readiness(ns, fd, ready, target=None):
    page = bytearray(frames.PAGE)
    struct.pack_into("<iHH", page, 17, fd, 9029, 0xffff)
    expected = page.copy()
    struct.pack_into("<H", expected, 23, 65 if ready else 0)
    if target:
        libc, descriptor = target
        raw = C.create_string_buffer(struct.pack("<iHH", descriptor, 9029, 0xffff), 8)
        got = sem.syscall(libc, 7, C.addressof(raw), 1, 0)
        require(got == int(ready) and raw.raw[6:] == expected[23:25], "Linux listener readiness")
    sem.frame_check(ns, 7, (BASE + 17, 1, 0, MASK), page, expected, bytearray(ns.ctx), int(ready))


def accept(ns, fd, nr, flags, capacity, target=None, *, rc=2):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    write = capacity is not None
    struct.pack_into("<I", page, 39, capacity or 0)
    expected = page.copy()
    actual = flags if nr == ACCEPT4 else 0
    if rc >= 0:
        if write:
            struct.pack_into("<I", expected, 39, 2)
            size = min(2, capacity)
            expected[51:51 + size] = UNNAMED[:size]
        graph = create.GRAPH
        inode = 2 - fd
        struct.pack_into("<Q", ctx, event.data_at(inode) + 56, 0)
        struct.pack_into("<4Q", ctx, graph + 64, 1, 3, 3, 0)
        struct.pack_into("<2Q", ctx, graph + 288, 1, int(bool(actual & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 480, 1, inode, 1, 3, 0, 1)
        struct.pack_into("<Q", ctx, event.STATUS + 16, actual & NONBLOCK)
    result = None
    if target:
        libc, descriptor = target
        buf = C.create_string_buffer(bytes(page), len(page))
        start = C.addressof(buf)
        got = sem.syscall(libc, nr, descriptor, start + 51 if write else 0,
                          start + 39 if write else 0, TAG | flags)
        if rc >= 0:
            require(got >= 0 and got != descriptor, f"Linux accept failed {got}")
            result = (libc, got)
        else:
            require(rc == got, f"Linux accept got {got} wanted {rc}")
        require(buf.raw == expected, "Linux accepted address")
    args = TAG | fd, BASE + 51 if write else 0, BASE + 39 if write else 0, TAG | flags
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)
    return result


def flags_at(ns, fd, flags, target=None):
    page = bytearray(frames.PAGE)
    for command, expected in ((1, int(bool(flags & CLOEXEC))), (3, 2 | (flags & NONBLOCK))):
        if target:
            libc, descriptor = target
            got = sem.syscall(libc, 72, descriptor, command)
            require(got == expected, f"Linux fcntl {command} got {got}")
        args = TAG | fd, TAG | command, 0, 0
        ctx = bytearray(ns.ctx)
        if command == 1:
            frame = frames.registers(TAG | 72, args[:3])
            frame[5] = 0
            saved = [frame[i] for i in create.dirs.task.REGISTERS]
            saved[0] = 72
            struct.pack_into("<16Q", ctx, 65696, *saved)
            ctx[65824:65920] = ctx[65600:65696]
            ctx[65920:70016] = page
            struct.pack_into("<Q", ctx, 70016, expected)
        sem.frame_check(ns, 72, args, page, page, ctx, expected)


def peer(ns, fd, name, length, target=None):
    page = bytearray(frames.PAGE)
    struct.pack_into("<I", page, 7, length)
    expected = page.copy()
    struct.pack_into("<I", expected, 7, len(name))
    size = min(length, len(name))
    expected[29:29 + size] = name[:size]
    if target:
        libc, descriptor = target
        buf = C.create_string_buffer(bytes(page), len(page))
        ptr = C.addressof(buf)
        got = sem.syscall(libc, 52, descriptor, ptr + 29, ptr + 7)
        require(not got and buf.raw == expected, "Linux getpeername")
    args = TAG | fd, BASE + 29, BASE + 7, MASK
    sem.frame_check(ns, 52, args, page, expected, bytearray(ns.ctx), 0)


def stream(ns, client, fd, read, count, target=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    start = event.data_at(client + 1)
    queue_id = int(fd != client) if read else int(fd == client)
    q = start + 8 * queue_id
    data = start + 64 + 2016 * queue_id
    size, = struct.unpack_from("<Q", ctx, q)
    amount = min(count, size if read else CAP - size)
    page[37:37 + count] = bytes((fd + i * 13) % 256 for i in range(count))
    expected = page.copy()
    if read:
        expected[37:37 + amount] = ctx[data:data + amount]
        ctx[data:data + size - amount] = ctx[data + amount:data + size]
        size -= amount
    else:
        ctx[data + size:data + size + amount] = page[37:37 + amount]
        size += amount
    struct.pack_into("<Q", ctx, q, size)
    nr, rc = int(not read), amount or -11
    if target:
        libc, descriptor = target
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, nr, descriptor, C.addressof(buf) + 37, count)
        require(got == rc and buf.raw == expected, f"Linux stream got {got} wanted {rc}")
    sem.frame_check(ns, nr, (fd, BASE + 37, count, MASK), page, expected, ctx, rc)


def failed_copyout(ns, fd, fault, target=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    struct.pack_into("<I", page, 39, LOW if fault == "negative" else 110)
    expected = page.copy()
    if fault == "address":
        struct.pack_into("<I", expected, 39, 2)
    struct.pack_into("<Q", ctx, event.data_at(2 - fd) + 56, 0)
    rc = -22 if fault == "negative" else -14

    def args(base):
        return 1 if fault == "address" else base + 55, 0 if fault == "length" else base + 39, 0

    if target:
        libc, descriptor = target
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, ACCEPT4, descriptor, *args(C.addressof(buf)))
        require(got == rc and buf.raw == expected, f"Linux accept copyout {fault} got {got}")
    sem.frame_check(ns, ACCEPT4, (fd, *args(BASE)), page, expected, ctx, rc)


def exercise(ns, libc=None):
    choices = ((ACCEPT, LOW), (ACCEPT4, 0), (ACCEPT4, NONBLOCK),
               (ACCEPT4, CLOEXEC), (ACCEPT4, NONBLOCK | CLOEXEC))
    for server, (nr, flags), capacity in itertools.product((0, 1), choices, (None, 0, 1, 2, 110, 'length', 'negative', 'address')):
        client = 1 - server
        bind.open_both(ns)
        descriptors = []
        try:
            if libc:
                for _ in (0, 1):
                    fd = sem.syscall(libc, SOCKET, 1, 1 | NONBLOCK, 0)
                    require(fd >= 0, "Linux socket")
                    descriptors.append(fd)
            listener = (libc, descriptors[server]) if libc else None
            source = (libc, descriptors[client]) if libc else None
            prefix = b"\x01\x00\x00hepta-link-" + struct.pack("<Q", os.getpid())
            name = prefix + bytes(range(110 - len(prefix))) if capacity == 110 else prefix
            connect(ns, client, name, -111, source)
            bind.bind(ns, server, server, name, linux=listener)
            connect(ns, client, name, -111, source)
            serve(ns, server, listener)
            connect(ns, client, name, -14, source, ptr=0)
            connect(ns, client, name[:-1], -111, source)
            readiness(ns, server, False, listener)
            connect(ns, client, name, 0, source)
            connect(ns, client, name, -106, source)
            peer(ns, client, name, 110, source)
            readiness(ns, server, True, listener)
            if isinstance(capacity, str):
                failed_copyout(ns, server, capacity, listener)
                readiness(ns, server, False, listener)
                accept(ns, server, ACCEPT, 0, 110, listener, rc=-11)
                continue
            stream(ns, client, client, False, CAP, source)
            accept(ns, server, ACCEPT4, 1, capacity, listener, rc=-22)
            readiness(ns, server, True, listener)
            child = accept(ns, server, nr, flags, capacity, listener)
            if child:
                descriptors.append(child[1])
            readiness(ns, server, False, listener)
            accept(ns, server, ACCEPT, 0, capacity, listener, rc=-11)
            flags_at(ns, 2, flags if nr == ACCEPT4 else 0, child)
            bind.query(ns, client, UNNAMED, 110, linux=source)
            bind.query(ns, 2, name, 110, linux=child)
            peer(ns, 2, UNNAMED, 110, child)
            peer(ns, client, name, capacity or 0, source)
            stream(ns, client, 2, True, 71, child)
            stream(ns, client, 2, False, CAP, child)
            stream(ns, client, client, True, CAP, source)
            stream(ns, client, 2, True, CAP, child)
            stream(ns, client, client, True, 17, source)
        finally:
            for fd in reversed(descriptors):
                os.close(fd)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for server in (0, 1):
        bind.open_both(ns)
        client = 1 - server
        name = b"\x01\x00\x00hia"
        bind.bind(ns, server, server, name)
        serve(ns, server)
        connect(ns, client, name, -14, ptr=BASE + 4097 - len(name))
        connect(ns, client, UNNAMED, -22)
        connect(ns, client, b"\x02\x00\x00", -22)
        connect(ns, client, UNNAMED + b"pathname", -95)
        connect(ns, client, name, 0, ptr=BASE + 4096 - len(name))
        for offsets in ((64, 288), (480,)):
            for at in offsets:
                struct.pack_into("<Q", ns.ctx, create.GRAPH + at, MASK)
            accept(ns, server, ACCEPT4, 0, 2, rc=-75)
            for at in offsets:
                struct.pack_into("<Q", ns.ctx, create.GRAPH + at, 0)
        accept(ns, server, ACCEPT, 0, 2)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    name = b"\x01\x00\x00a\x00b\x00c"
    code.extend([f"movabs $0x6300620061000001, %rax", f"movq %rax, {BASE + 105:#x}"])
    for offset in (119, 129, 139):
        code.append(f"movl $110, {BASE + offset:#x}")
        struct.pack_into("<I", page, offset, 2 if offset == 119 else len(name))
    page[105:113] = page[161:169] = page[181:189] = name
    page[151:153] = UNNAMED
    page[201:206], page[211:215] = b"alpha", b"beta"
    for offset, mask in ((221, 65), (231, 0)):
        code.extend([f"movabs $0x234500000000, %rax", f"movq %rax, {BASE + offset:#x}"])
        struct.pack_into("<iHH", page, offset, 0, 9029, mask)
    calls = [
        (CONNECT, (0, 0, 0), -9), (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (SOCKET, (1, 1 | NONBLOCK, 0), 0), (SOCKET, (1, 1 | NONBLOCK, 0), 1),
        (BIND, (0, BASE + 105, 8), 0), (CONNECT, (1, BASE + 105, 8), -111),
        (LISTEN, (0, 1), 0), (CONNECT | TAG, (TAG | 1, BASE + 105, TAG | 8), 0),
        (7, (BASE + 221, 1, 0), 1), (1, (1, BASE, 5), 5),
        (ACCEPT4, (0, BASE + 151, BASE + 119, TAG | CLOEXEC | NONBLOCK), 2),
        (72, (2, 1, 0), 1), (72, (2, 3, 0), 2 | NONBLOCK),
        (7, (BASE + 231, 1, 0), 0), (ACCEPT, (0, 0, 0), -11),
        (3, (0,), 0), (51, (2, BASE + 161, BASE + 129), 0),
        (52, (1, BASE + 181, BASE + 139), 0), (0, (2, BASE + 201, 8), 5),
        (1, (2, BASE + 8, 4), 4), (0, (1, BASE + 211, 8), 4),
        (3, (2,), 0), (0, (1, BASE + 241, 1), 0), (3, (1,), 0),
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
    (output / "socket_connect-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

