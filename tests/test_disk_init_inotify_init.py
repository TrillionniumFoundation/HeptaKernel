#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise inotify queue creation, descriptor state, polling and dequeue."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import tempfile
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
import test_disk_init_event_pwait as epwait
import test_disk_init_pipe_control as parent
from test_disk_init_credential_guest import check
from build_disk_init_inotify_init import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
INIT, INIT1 = 253, 294
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
MARKER, PAGE = 0x52000000, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, INIT, INIT1}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def allocate(ns, nr=INIT1, flags=NONBLOCK, *, slot=0, full=False, linux=None):
    memfd.prepare(ns, slot, free=() if full else (slot,))
    ns.ctx[event.STATUS:event.STATUS + 64] = bytes(64)
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    inode = slot + 1
    options = flags if nr == INIT1 else 0
    if options & ~(CLOEXEC | NONBLOCK):
        rc = -22
    elif full:
        rc = -28
    else:
        rc = 0
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph, 1, 1, 1, 0)
        struct.pack_into("<2Q", ctx, graph + 256, 1, int(bool(options & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384, 1, inode, 0, 1, 0, 1)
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
    if linux:
        got = sem.syscall(linux, nr, TAG | flags)
        require((got == rc if rc else got >= 0), f"Linux inotify init {nr} {flags} returned {got}")
        if got >= 0:
            require(sem.syscall(linux, 72, got, 1, 0) == int(bool(options & CLOEXEC)), "FD_CLOEXEC")
            require(sem.syscall(linux, 72, got, 3, 0) == options & NONBLOCK, "inotify flags")
    sem.frame_check(ns, nr, (TAG | flags, MASK, MASK, MASK), page, page, ctx, rc)
    return got if linux else rc


def pending(ctx, slot):
    length = struct.unpack_from("<Q", ctx, memfd.STATE + slot * 8)[0] - MARKER
    require(0 <= length <= 4032 and length % 16 == 0, "notification count")
    return length


def ignored(wd):
    return struct.pack("<iIII", wd, 0x8000, 0, 0)


def seed(ctx, slot, data):
    start = event.data_at(slot + 1) + 64
    require(len(data) <= 4032 and not len(data) % 16, "notification fixture")
    ctx[start:start + len(data)] = data
    struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER + len(data))


def read(ns, count, *, slot=0, ptr=BASE + 1, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    expected = page.copy()
    length = pending(ctx, slot)
    amount = min(length, count // 16 * 16)
    if not length:
        options, = struct.unpack_from("<Q", ctx, event.STATUS)
        rc = -11 if options & NONBLOCK else -95
    elif not amount:
        rc = -22
    elif not epwait.mapped(ptr, amount):
        rc = -14
    else:
        start = event.data_at(slot + 1) + 64
        expected[ptr - BASE:ptr - BASE + amount] = ctx[start:start + amount]
        seed(ctx, slot, ctx[start + amount:start + length])
        rc = amount
    if linux:
        libc, descriptor = linux
        require(rc != -95 and epwait.mapped(ptr, count), "Linux read span")
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, 0, descriptor, C.addressof(buf) + ptr - BASE, count)
        require(got == rc and buf.raw == expected, f"Linux inotify read {count} got {got} wanted {rc}")
    sem.frame_check(ns, 0, (TAG, ptr, count, MASK), page, expected, ctx, rc)


def readiness(ns, *, slot=0, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    expected = page.copy()
    length = pending(ctx, slot)
    mask = 65 if length else 0
    struct.pack_into("<I", expected, 7, length)
    if linux:
        libc, fd = linux
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, 16, fd, 21531, C.addressof(buf) + 7)
        require(got == 0 and buf.raw == expected, "Linux notification bytes")
    sem.frame_check(ns, 16, (TAG, TAG | 21531, BASE + 7, MASK), page, expected, ctx, 0)
    if linux:
        pollfd = C.create_string_buffer(struct.pack("<iHH", fd, 325, 0xffff), 8)
        got = sem.syscall(libc, 7, C.addressof(pollfd), 1, 0)
        require(got == int(bool(mask)) and pollfd.raw == struct.pack("<iHH", fd, 325, mask),
                "Linux inotify poll")
    struct.pack_into("<iHH", page, 1, 0, 325, 0xffff)
    expected = page.copy()
    struct.pack_into("<H", expected, 7, mask)
    sem.frame_check(ns, 7, (BASE + 1, 1, 0, MASK), page, expected,
                    bytearray(ns.ctx), int(bool(mask)))


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot, nr, flags in itertools.product((0, 1), (INIT, INIT1),
            (0, 1, NONBLOCK, CLOEXEC, NONBLOCK | CLOEXEC, 0xffffffff)):
        allocate(ns, nr, flags, slot=slot)
    allocate(ns, full=True)
    for slot in (0, 1):
        allocate(ns, slot=slot)
        readiness(ns, slot=slot)
        read(ns, 16, slot=slot)
        data = b"".join(ignored(i + 1) for i in range(252))
        for count in range(257):
            seed(ns.ctx, slot, data)
            read(ns, count, slot=slot)
            readiness(ns, slot=slot)
        for at in range(PAGE - 72, PAGE + 1):
            seed(ns.ctx, slot, data)
            read(ns, 64, slot=slot, ptr=BASE + at)
        seed(ns.ctx, slot, data)
        read(ns, PAGE, slot=slot, ptr=BASE)
        readiness(ns, slot=slot)
    return {"frames": ns.calls}


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    allocate(ns, flags=1, linux=libc)
    with tempfile.TemporaryDirectory() as root:
        raw = C.create_string_buffer(os.fsencode(root))
        for nr, flags in ((INIT, 0xffffffff), (INIT1, 0), (INIT1, CLOEXEC), (INIT1, NONBLOCK),
                          (INIT1, CLOEXEC | NONBLOCK)):
            slot = int(bool(flags & NONBLOCK))
            fd = allocate(ns, nr, flags, slot=slot, linux=libc)
            active = libc, fd
            try:
                readiness(ns, slot=slot, linux=active)
                records = []
                for i in range(17):
                    wd = sem.syscall(libc, 254, fd, C.addressof(raw), 0x20)
                    require(wd > 0 and sem.syscall(libc, 255, fd, wd) == 0, "Linux IN_IGNORED")
                    records.append(ignored(wd))
                seed(ns.ctx, slot, b"".join(records))
                for count in (1, 15, 16, 17, 63, 129, 256):
                    readiness(ns, slot=slot, linux=active)
                    read(ns, count, slot=slot, linux=active)
                readiness(ns, slot=slot, linux=active)
                if nr == INIT1 and flags & NONBLOCK:
                    read(ns, 16, slot=slot, linux=active)
            finally:
                os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code, page = parent.pair.ep.setup()
    pollfd = 325 << 32
    code.extend([f"movabs ${pollfd:#x}, %rax", f"movq %rax, {BASE + 83:#x}"])
    struct.pack_into("<Q", page, 83, pollfd)
    struct.pack_into("<I", page, 71, 0)
    calls = [
        (INIT1, (7,), -22), (INIT, (), -28), (87, (BASE,), 0),
        (INIT1 | TAG, (TAG | NONBLOCK | CLOEXEC,), 0),
        (72, (0, 1, 0), 1), (72, (0, 3, 0), NONBLOCK),
        (0, (0, BASE + 41, 16), -11), (1, (0, BASE, 3), -9),
        (16, (0, 21531, BASE + 71), 0), (7, (BASE + 83, 1, 0), 0),
        (32, (0,), 1), (3, (0,), 0), (0, (1, BASE + 1, 64), -11),
        (3, (1,), 0), (INIT, (MASK,), 0), (72, (0, 3, 0), 0), (3, (0,), 0),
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
    (output / "inotify_init-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

