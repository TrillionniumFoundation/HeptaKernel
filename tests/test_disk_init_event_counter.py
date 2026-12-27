#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise eventfd counters, semaphore reads, sharing and nonblocking limits."""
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
import test_disk_init_keep_caps as parent
from test_disk_init_credential_guest import check
from build_disk_init_event_counter import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
EVENT, EVENT2 = 284, 290
READ, WRITE, SEEK, PREAD, PWRITE = 0, 1, 8, 17, 18
SEMAPHORE, NONBLOCK, CLOEXEC = 1, 2048, 524288
FLAGS = SEMAPHORE | NONBLOCK | CLOEXEC
MARKER, STATUS, LOW = 1 << 30, 122160, 0xffffffff
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, EVENT, EVENT2}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return parent.selector_checks(library, extra=METADATA)


def data_at(inode):
    return create.GRAPH + 784 + 4112 * (inode - 1)


def allocate(ns, nr, value, flags, slot=0, *, full=False, linux=None):
    memfd.prepare(ns, slot, free=() if full else (slot,))
    ns.ctx[STATUS:STATUS + 64] = bytes(64)
    page = bytearray(frames.PAGE)
    ctx = bytearray(ns.ctx)
    options = flags if nr == EVENT2 else 0
    args = TAG | value, TAG | flags, MASK, MASK
    rc = -22 if options & ~FLAGS else -28 if full else 0
    if not rc:
        inode = slot + 1
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph, 1, 1, 3, 0)
        struct.pack_into("<2Q", ctx, graph + 256, 1, int(bool(options & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384, 1, inode, 0, 3, 0, 1)
        base = data_at(inode) - 16
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<3Q4088x", ctx, base, generation + 1, 0, value)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER | (options & SEMAPHORE))
        struct.pack_into("<Q", ctx, STATUS, options & NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    if linux:
        actual = sem.syscall(linux, nr, *args[:2])
        require((actual == rc < 0) or (rc == 0 and actual >= 0), "Linux eventfd allocation")
    sem.frame_check(ns, nr, args, page, page, ctx, rc)
    return actual if linux else rc


def io(ns, nr, *, inode=1, value=0, count=8, ptr=BASE + 3, whence=0, linux=None):
    page = bytearray(frames.PAGE)
    valid = BASE <= ptr <= BASE + 4088
    if valid:
        struct.pack_into("<Q", page, ptr - BASE, value)
    ctx, expected = bytearray(ns.ctx), page.copy()
    pos = data_at(inode)
    counter, = struct.unpack_from("<Q", ctx, pos)
    tag, = struct.unpack_from("<Q", ctx, memfd.STATE + 8 * (inode - 1))
    flags, = struct.unpack_from("<Q", ctx, STATUS)
    wait = -11 if flags & NONBLOCK else -95
    args = TAG, ptr, count, 0
    if nr == SEEK:
        args = TAG, 13, TAG | whence, 0
        rc = 0 if whence <= 4 else -22
    elif nr in (PREAD, PWRITE):
        rc = -29
    elif count < 8 or (nr == WRITE and count != 8):
        rc = -22
    elif nr == READ:
        if not counter:
            rc = wait
        else:
            out = 1 if tag & SEMAPHORE else counter
            counter -= out
            rc = 8 if valid else -14
            if valid:
                struct.pack_into("<Q", expected, ptr - BASE, out)
    elif not valid:
        rc = -14
    elif value == MASK:
        rc = -22
    elif value + counter >= MASK:
        rc = wait
    else:
        counter += value
        rc = 8
    struct.pack_into("<Q", ctx, pos, counter)
    if linux:
        libc, fd = linux
        require(rc != -95 and (not ptr or valid), "Linux eventfd I/O scope")
        data = C.create_string_buffer(bytes(page), len(page))
        if nr == SEEK:
            got = sem.syscall(libc, nr, fd, *args[1:])
        else:
            require(not ptr or count <= BASE + 4096 - ptr, "Linux user span")
            at = C.addressof(data) + ptr - BASE if ptr else 0
            got = sem.syscall(libc, nr, fd, at, count, 0)
        require(got == rc and data.raw == expected,
                f"Linux eventfd {nr} {args} {value} got {got} expected {rc}")
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)


def check_flags(ns, flags, linux):
    libc, fd = linux
    for cmd, expected in ((1, int(bool(flags & CLOEXEC))), (3, 2 | (flags & NONBLOCK))):
        rc = sem.syscall(libc, 72, fd, cmd, 0)
        require(rc == expected, f"Linux eventfd fcntl {cmd} flags {flags}")
        page = bytearray(frames.PAGE)
        args = TAG, TAG | cmd, 0, 0
        ctx = bytearray(ns.ctx)
        if cmd == 1:
            frame = frames.registers(TAG | 72, args[:3])
            frame[5] = 0
            saved = [frame[i] for i in create.dirs.task.REGISTERS]
            saved[0] = 72
            struct.pack_into("<16Q", ctx, 65696, *saved)
            ctx[65824:65920] = ctx[65600:65696]
            ctx[65920:70016] = page
            struct.pack_into("<Q", ctx, 70016, rc)
        sem.frame_check(ns, 72, args, page, page, ctx, rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot, nr, value, flags, full in itertools.product(
            (0, 1), (EVENT, EVENT2), (0, 1, LOW), (0, 1, 2, NONBLOCK, CLOEXEC, FLAGS, LOW),
            (False, True)):
        allocate(ns, nr, value, flags, slot, full=full)
    for slot, flags in itertools.product((0, 1), (0, 1, NONBLOCK, FLAGS)):
        allocate(ns, EVENT2, 0, flags, slot)
        for nr, count, ptr in itertools.product(
                (READ, WRITE, SEEK, PREAD, PWRITE), (0, 7, 8, 9, 4096),
                (0, BASE - 1, BASE + 3, BASE + 4088, BASE + 4089, MASK)):
            io(ns, nr, inode=slot + 1, count=count, ptr=ptr, value=1)
    allocate(ns, EVENT2, 0, NONBLOCK)
    for offset in range(4097):
        io(ns, WRITE, ptr=BASE + offset, value=offset + 1)
        io(ns, READ, ptr=BASE + offset)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for nr, flags in ((EVENT, LOW), (EVENT2, 0), (EVENT2, 1), (EVENT2, NONBLOCK),
                      (EVENT2, CLOEXEC), (EVENT2, FLAGS)):
        fd = allocate(ns, nr, 3, flags, linux=libc)
        try:
            mode = flags if nr == EVENT2 else 0
            linux = libc, fd
            check_flags(ns, mode, linux)
            for whence in (0, 1, 2, 3, 4, 5, LOW):
                io(ns, SEEK, whence=whence, linux=linux)
            for op in (PREAD, PWRITE):
                io(ns, op, linux=linux)
            for op, length in itertools.product((READ, WRITE), (0, 7)):
                io(ns, op, count=length, linux=linux)
            io(ns, WRITE, count=9, linux=linux)
            io(ns, WRITE, ptr=0, linux=linux)
            io(ns, WRITE, value=MASK, linux=linux)
            io(ns, WRITE, value=2, linux=linux)
            io(ns, READ, count=9, linux=linux)
            if mode & SEMAPHORE:
                for _ in range(4):
                    io(ns, READ, linux=linux)
            if mode & NONBLOCK:
                io(ns, READ, linux=linux)
                io(ns, WRITE, value=1, linux=linux)
                io(ns, READ, ptr=0, linux=linux)
                io(ns, READ, linux=linux)
                io(ns, WRITE, value=MASK - 1, linux=linux)
                io(ns, WRITE, value=1, linux=linux)
                io(ns, WRITE, value=0, linux=linux)
                io(ns, READ, linux=linux)
        finally:
            os.close(fd)
    for flags in (2, LOW):
        allocate(ns, EVENT2, 0, flags, linux=libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    for at, data in ((0, b"alpha"), (8, b"beta")):
        page[at:at + 8] = data.ljust(8, b"\0")
        value = int.from_bytes(page[at:at + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
    for at, value in ((103, 7), (119, 1), (135, MASK), (151, MASK - 1)):
        struct.pack_into("<Q", page, at, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
    for at, value in ((211, 1), (227, 1), (243, 1), (259, 10), (275, MASK - 1)):
        struct.pack_into("<Q", page, at, value)
    calls = [
        (EVENT2, (1, 2), -22), (EVENT, (1,), -28), (87, (BASE,), 0),
        (EVENT2 | TAG, (TAG | 3, TAG | FLAGS), 0), (72, (0, 1, 0), 1),
        (72, (0, 3, 0), 2 | NONBLOCK), (32, (0,), 1), (72, (1, 1, 0), 0),
        (READ, (1, BASE + 211, 8), 8), (READ, (0, BASE + 227, 9), 8),
        (READ, (1, BASE + 243, 8), 8), (READ, (0, BASE + 243, 8), -11),
        (WRITE, (0, BASE + 103, 7), -22), (WRITE, (1, BASE + 103, 9), -22),
        (WRITE, (0, BASE + 135, 8), -22), (WRITE, (1, BASE + 151, 8), 8),
        (WRITE, (0, BASE + 119, 8), -11), (3, (1,), 0), (3, (0,), 0),
        (EVENT, (3,), 0), (72, (0, 3, 0), 2),
        (WRITE, (0, BASE + 103, 8), 8), (READ, (0, BASE + 259, 8), 8),
        (SEEK, (0, 5, 0), 0), (PREAD, (0, BASE + 275, 8, 0), -29),
        (PWRITE, (0, BASE + 103, 8, 0), -29),
        (295, (0, BASE, 0, 0), -95), (296, (0, BASE, 0, 0), -95),
        (SEEK, (0, 5, 5), -22),
        (77, (0, 9), -95), (285, (0, 0, 0, 4), -95),
        (87, (BASE + 8,), 0), (EVENT2, (0, NONBLOCK), 1),
        (WRITE, (1, BASE + 151, 8), 8), (READ, (1, BASE + 275, 8), 8),
        (READ, (1, BASE + 275, 8), -11), (436, (0, 1, 0), 0),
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
    (output / "event_counter-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

