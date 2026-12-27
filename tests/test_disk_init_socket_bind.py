#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check abstract AF_UNIX stream binding and exact name lengths."""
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
import test_disk_init_socket_open as parent
from test_disk_init_credential_guest import check
from build_disk_init_socket_bind import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
BIND, GET = 49, 51
SOCKET, NONBLOCK, MARKER = parent.SOCKET, parent.NONBLOCK, parent.MARKER
PAGE = 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, BIND}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def bind(ns, slot, fd, name, *, ptr=BASE + 7, width=None, conflict=False, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    start = event.data_at(slot + 1)
    width = len(name) if width is None else width
    if epwait.mapped(ptr, len(name)):
        page[ptr - BASE:ptr - BASE + len(name)] = name
    if not width or width > 128:
        rc = -22
    elif not epwait.mapped(ptr, width):
        rc = -14
    elif width < 2 or width > 110 or name[:2] != b"\x01\x00":
        rc = -22
    elif width == 2 or name[2] != 0:
        rc = -95
    elif ctx[start + 56]:
        rc = -22
    elif conflict:
        rc = -98
    else:
        rc = 0
        struct.pack_into("<Q", ctx, start + 56, width)
        ctx[start + 64:start + 64 + width] = name[:width]
    if linux:
        libc, descriptor = linux
        require(rc != -95 and (not ptr or epwait.mapped(ptr, len(name))), "Linux name span")
        data = C.create_string_buffer(name, max(len(name), 128))
        got = sem.syscall(libc, BIND, descriptor, C.addressof(data) if ptr else 0, TAG | width)
        require(got == rc, f"Linux bind length {width} got {got} wanted {rc}")
    sem.frame_check(ns, BIND, (TAG | fd, ptr, TAG | width, MASK), page, page.copy(), ctx, rc)


def query(ns, fd, name, length, *, ptr=BASE + 79, lenp=BASE + 61, linux=None):
    page = bytearray(frames.PAGE)
    if epwait.mapped(lenp, 4):
        struct.pack_into("<I", page, lenp - BASE, length)
    expected = page.copy()
    if not epwait.mapped(lenp, 4):
        rc = -14
    elif length > 0x7fffffff:
        rc = -22
    else:
        struct.pack_into("<I", expected, lenp - BASE, len(name))
        count = min(len(name), length)
        rc = 0
        if count:
            if not epwait.mapped(ptr, count):
                rc = -14
            else:
                expected[ptr - BASE:ptr - BASE + count] = name[:count]
    if linux:
        libc, descriptor = linux
        require(not ptr or epwait.mapped(ptr, len(name)), "Linux get span")
        require(not lenp or epwait.mapped(lenp, 4), "Linux length span")
        buf = C.create_string_buffer(bytes(page), len(page))
        position = C.addressof(buf) + ptr - BASE if ptr else 0
        size = C.addressof(buf) + lenp - BASE if lenp else 0
        got = sem.syscall(libc, GET, descriptor, position, size)
        require(got == rc and buf.raw == expected, f"Linux getsockname {length} got {got} wanted {rc}")
    sem.frame_check(ns, GET, (TAG | fd, ptr, lenp, MASK), page, expected, bytearray(ns.ctx), rc)


def open_both(ns):
    memfd.prepare(ns, free=(0, 1))
    ns.ctx[event.STATUS:event.STATUS + 64] = bytes(64)
    for slot in (0, 1):
        inode = slot + 1
        ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32 * slot, 1, inode, 3, 0)
        struct.pack_into("<2Q", ctx, graph + 256 + 16 * slot, 1, 0)
        struct.pack_into("<6Q", ctx, graph + 384 + 48 * slot, 1, inode, 0, 3, 0, 1)
        base = event.data_at(inode) - 16
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<2Q4096x", ctx, base, generation + 1, 0)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER)
        struct.pack_into("<Q", ctx, event.STATUS + 8 * slot, NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
        sem.frame_check(ns, SOCKET, (1, 1 | NONBLOCK, 0, MASK), page, page.copy(), ctx, slot)


def exercise(ns, libc=None):
    for width in (25, 31, 65, 109, 110):
        open_both(ns)
        descriptors = []
        try:
            if libc:
                for _ in (0, 1):
                    fd = sem.syscall(libc, SOCKET, 1, 1 | NONBLOCK, 0)
                    require(fd >= 0, "Linux socket")
                    descriptors.append(fd)
            target = [(libc, fd) for fd in descriptors] if libc else (None, None)
            prefix = b"\x01\x00\x00hepta\x00" + struct.pack("<Q", os.getpid())
            name = (prefix + bytes(range(120)))[:width]
            alt = name[:-1] + bytes((name[-1] ^ 1,))
            for length in (0, 1, 111, 128, 129, LOW):
                bind(ns, 0, 0, name + bytes(128 - width), width=length, linux=target[0])
            bind(ns, 0, 0, b"\x02\x00\x00bad", linux=target[0])
            bind(ns, 0, 0, name, ptr=0, linux=target[0])
            bind(ns, 0, 0, name, linux=target[0])
            bind(ns, 0, 0, alt, linux=target[0])
            bind(ns, 1, 1, name, conflict=True, linux=target[1])
            bind(ns, 1, 1, alt, linux=target[1])
            for i, address in enumerate((name, alt)):
                for length in (0, 1, 2, 3, 15, width - 1, width, width + 1, 128, LOW):
                    query(ns, i, address, length, linux=target[i])
                query(ns, i, address, 1, lenp=0, linux=target[i])
                query(ns, i, address, 0, ptr=0, linux=target[i])
        finally:
            for fd in descriptors:
                os.close(fd)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for length in range(3, 111):
        parent.allocate(ns)
        name = b"\x01\x00\x00" + bytes(range(length - 3))
        bind(ns, 0, 0, name, ptr=BASE + PAGE - length + 1)
        bind(ns, 0, 0, name, ptr=BASE + PAGE - length)
        query(ns, 0, name, length, ptr=BASE + PAGE - length)
        query(ns, 0, name, length, ptr=BASE + PAGE - length + 1)
        query(ns, 0, name, length, ptr=BASE + 61)
    parent.allocate(ns)
    bind(ns, 0, 0, b"\x01\x00")
    bind(ns, 0, 0, b"\x01\x00name")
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
    code.extend([f"movabs $0x6300620061000001, %rax", f"movq %rax, {BASE + 105:#x}",
                 f"movl $16, {BASE + 131:#x}", f"movl $5, {BASE + 141:#x}"])
    page[105:113] = page[151:159] = name
    page[171:176] = name[:5]
    struct.pack_into("<I", page, 131, len(name))
    struct.pack_into("<I", page, 141, len(name))
    calls = [
        (BIND, (0, 0, 0), -9), (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (SOCKET, (1, 1, 0), 0), (SOCKET, (1, 1, 0), 1),
        (BIND | TAG, (TAG, BASE + 105, TAG | 8), 0),
        (BIND, (0, BASE + 105, 8), -22), (BIND, (1, BASE + 105, 8), -98),
        (32, (0,), 2), (3, (0,), 0), (GET, (2, BASE + 151, BASE + 131), 0),
        (BIND, (1, BASE + 105, 8), -98), (3, (2,), 0),
        (BIND, (1, BASE + 105, 8), 0), (GET, (1, BASE + 171, BASE + 141), 0),
        (3, (1,), 0),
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
    (output / "socket_bind-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

