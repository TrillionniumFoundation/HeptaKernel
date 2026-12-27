#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check Linux socket creation and unconnected UNIX stream semantics."""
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
import test_disk_init_socket_batch as parent
import test_disk_init_socket_shutdown as shut
import test_disk_init_socket_names as names
import test_disk_init_socket_options as opts
import test_disk_init_socket_stat as status
from test_disk_init_credential_guest import check
from build_disk_init_socket_open import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SOCKET, MARKER = 41, 0x55000000
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, SOCKET}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def allocate(ns, flags=NONBLOCK, *, slot=0, full=False, family=1, kind=1, protocol=0, linux=None):
    memfd.prepare(ns, slot, free=() if full else (slot,))
    ns.ctx[event.STATUS:event.STATUS + 64] = bytes(64)
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    inode = slot + 1
    options = flags | kind
    if options & ~(CLOEXEC | NONBLOCK | 15):
        rc = -22
    elif family != 1 or (options & 15) != 1:
        rc = -95
    elif protocol not in (0, 1):
        rc = -93
    elif full:
        rc = -28
    else:
        rc = 0
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph, 1, 1, 3, 0)
        struct.pack_into("<2Q", ctx, graph + 256, 1, int(bool(options & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384, 1, inode, 0, 3, 0, 1)
        base = event.data_at(inode) - 16
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<2Q4096x", ctx, base, generation + 1, 0)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER)
        struct.pack_into("<Q", ctx, event.STATUS, options & NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    args = TAG | family, TAG | options, TAG | protocol, MASK
    if linux:
        got = sem.syscall(linux, SOCKET, *args[:3])
        require(got == rc if rc else got >= 0, f"Linux socket {args} got {got} expected {rc}")
        if got >= 0:
            require(sem.syscall(linux, 72, got, 1, 0) == int(bool(flags & CLOEXEC)), "close flag")
            require(sem.syscall(linux, 72, got, 3, 0) == 2 | (flags & NONBLOCK), "socket flags")
    sem.frame_check(ns, SOCKET, args, page, page.copy(), ctx, rc)
    return got if linux else rc


def observe(ns, shutdown, target=None):
    page = bytearray(frames.PAGE)
    if target:
        libc, sock = target
    for nr, n, status_rc in ((0, 0, 0), (0, 1, -22), (1, 0, -107), (1, 1, -107),
                             (44, 1, -107), (45, 0, -22), (45, 1, -22)):
        flags = 16384 if nr == 44 else 0
        if target:
            buf = C.create_string_buffer(bytes(page), len(page))
            got = sem.syscall(libc, nr, sock, C.addressof(buf), n, flags, 0, 0)
            require(got == status_rc and buf.raw == page, f"Linux unconnected {nr} {n} got {got}")
        args = TAG, BASE, n, flags, 0, 0
        epwait.frame_check(ns, nr, args, page, page.copy(), bytearray(ns.ctx), status_rc)
    if target:
        require(sem.syscall(libc, 52, sock, 0, 0) == -107, "Linux unconnected peer")
    sem.frame_check(ns, 52, (TAG, 0, 0, MASK), page, page.copy(), bytearray(ns.ctx), -107)
    names.query(ns, 51, 0, 32, linux=target)
    for interest in (0, 65, 260, 9029):
        struct.pack_into("<iHH", page, 9, 0, interest, 0xffff)
        expected = page.copy()
        readiness = 9029 if shutdown in (0, 2) else 772
        mask = 16 | (interest & readiness)
        struct.pack_into("<H", expected, 15, mask)
        if target:
            buf = C.create_string_buffer(struct.pack("<iHH", sock, interest, 0xffff), 8)
            got = sem.syscall(libc, 7, C.addressof(buf), 1, 0)
            require(got == 1 and buf.raw[6:] == expected[15:17], "Linux unconnected poll")
        sem.frame_check(ns, 7, (BASE + 9, 1, 0, MASK), page, expected, bytearray(ns.ctx), 1)


def exercise(ns, libc=None):
    for proto in (2, 3, 255):
        allocate(ns, protocol=proto, linux=libc)
    allocate(ns, flags=0x100, linux=libc)
    for slot, flags, how in itertools.product((0, 1), (0, NONBLOCK, CLOEXEC, NONBLOCK | CLOEXEC),
                                               (None, 0, 1, 2)):
        fd = allocate(ns, flags, slot=slot, protocol=slot, linux=libc)
        linux = (libc, (fd,)) if libc else None
        try:
            if how is not None:
                shut.shutdown(ns, slot, 0, how, linux)
            observe(ns, how, (libc, fd) if libc else None)
            opts.option(ns, slot, opts.SET, 0, 9, 4, linux=linux)
            opts.option(ns, slot, opts.GET, 0, 9, 4, linux=linux)
        finally:
            if libc:
                os.close(fd)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for slot, family, kind in itertools.product((0, 1), (1, 2), range(16)):
        allocate(ns, slot=slot, family=family, kind=kind)
    allocate(ns, full=True)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    pollfd = 9029 << 32
    code.extend([f"movabs ${pollfd:#x}, %rax", f"movq %rax, {BASE + 105:#x}",
                 f"movl $10, {BASE + 131:#x}"])
    struct.pack_into("<iHH", page, 105, 0, 9029, 788)
    struct.pack_into("<H", page, 121, 1)
    struct.pack_into("<I", page, 131, 2)
    page[149:293] = status.record(0, 0)
    calls = [
        (SOCKET, (1, 1, 2), -93), (SOCKET, (1, 1, 0), -28),
        (87, (BASE,), 0),
        (SOCKET | TAG, (TAG | 1, TAG | 1 | NONBLOCK | CLOEXEC, TAG), 0),
        (72, (0, 1, 0), 1), (72, (0, 3, 0), NONBLOCK | 2),
        (7, (BASE + 105, 1, 0), 1), (51, (0, BASE + 121, BASE + 131), 0),
        (52, (0, 0, 0), -107), (0, (0, BASE, 1), -22), (1, (0, BASE, 1), -107),
        (32, (0,), 1), (3, (0,), 0), (5, (1, BASE + 149), 0),
        (48, (1, 2), 0), (3, (1,), 0), (SOCKET, (1, 1, 0), 0), (3, (0,), 0),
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
    (output / "socket_open-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

