#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify unprivileged fanotify group allocation and idle descriptors against Linux."""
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
import test_disk_init_root_readonly as parent
from test_disk_init_credential_guest import check
from build_disk_init_fanotify_init import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
INIT, FAN_CLOEXEC, FAN_NONBLOCK = 300, 1, 2
FID, DFID, NAME, TARGET, MNT = 512, 1024, 2048, 4096, 16384
NONBLOCK, MARKER = event.NONBLOCK, 0x5a000000
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, INIT}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset(), metadata_only=frozenset()):
    return parent.selector_checks(library, extra=extra, metadata_only=metadata_only | {INIT})


def allocate(ns, flags, events, rc=0, *, slot=0, full=False, linux=None):
    memfd.prepare(ns, slot, free=() if full else (slot,))
    ns.ctx[event.STATUS:event.STATUS + 64] = bytes(64)
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    inode = slot + 1
    args = TAG | flags, TAG | events, MASK, MASK
    if rc == 0:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph, 1, 1, 3, 0)
        struct.pack_into("<2Q", ctx, graph + 256, 1, int(bool(flags & FAN_CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384, 1, inode, 0, 3, 0, 1)
        base = event.data_at(inode) - 16
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<4Q4080x", ctx, base, generation + 1, 0, flags, events)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER)
        struct.pack_into("<Q", ctx, event.STATUS, NONBLOCK if flags & FAN_NONBLOCK else 0)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    sem.frame_check(ns, INIT, args, page, page, ctx, rc)
    if linux:
        got = sem.syscall(linux, INIT, *args[:2])
        require(got == rc if rc else got >= 0,
                f"Linux fanotify_init {flags:#x} {events:#x} got {got} expected {rc}")
        if got >= 0:
            return linux, got
    return None


def flags_at(ns, fd, flags, target=None):
    page = bytearray(frames.PAGE)
    for cmd, rc in ((1, int(bool(flags & FAN_CLOEXEC))), (3, 2 | (NONBLOCK if flags & FAN_NONBLOCK else 0))):
        if target:
            libc, desc = target
            got = sem.syscall(libc, 72, desc, cmd)
            require(got == rc, f"Linux fcntl {cmd} got {got} expected {rc}")
        ctx = bytearray(ns.ctx)
        args = TAG | fd, TAG | cmd, 0, 0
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


def readiness(ns, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    expected = page.copy()
    length = mask = 0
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
                "Linux fanotify poll")
    struct.pack_into("<iHH", page, 1, 0, 325, 0xffff)
    expected = page.copy()
    struct.pack_into("<H", expected, 7, mask)
    sem.frame_check(ns, 7, (BASE + 1, 1, 0, MASK), page, expected,
                    bytearray(ns.ctx), int(bool(mask)))


def io(ns, nr, count, rc, target=None):
    page = bytearray(frames.PAGE)
    pos = 137 if nr == 8 else BASE
    if target:
        libc, fd = target
        buf = C.create_string_buffer(bytes(page), len(page))
        ptr = pos if nr == 8 else C.addressof(buf)
        got = sem.syscall(libc, nr, fd, ptr, count, 0)
        require(got == rc and buf.raw == page, f"Linux fanotify I/O {nr} {count} got {got}")
    sem.frame_check(ns, nr, (TAG, pos, count, 0), page, page, bytearray(ns.ctx), rc)


def exercise(ns, libc=None):
    for flags in (0, 1, 2, 3, 4, 8, 16, 32, 64, 128, 256, 8192, 32768, LOW):
        allocate(ns, flags, 0, -1, linux=libc)
    for flags in (4, 8, 16, 32, 64, 128, 256, 8192):
        allocate(ns, FID | flags, 0, -1, linux=libc)
    for bad in (NAME, FID | NAME, TARGET, FID | TARGET, DFID | NAME | TARGET,
                FID | MNT, FID | 32768, FID | 0x80000000):
        allocate(ns, bad, 0, -22, linux=libc)
    for n in range(32):
        if n not in (0, 1, 10, 11, 12, 15, 18, 19, 20):
            allocate(ns, FID, 1 << n, -22, linux=libc)
    for bad in (3, LOW, 0x1c9c03):
        allocate(ns, FID, bad, -22, linux=libc)
    reports = (FID, DFID, FID | DFID, DFID | NAME, FID | DFID | NAME, FID | DFID | NAME | TARGET)
    for slot, report, options in itertools.product((0, 1), reports, range(4)):
        flags = report | options
        target = allocate(ns, flags, (0, 1, 2, 0x1c9c02)[options], slot=slot, linux=libc)
        try:
            flags_at(ns, 0, flags, target)
            readiness(ns, target)
            for nr, count, rc in ((1, 24, -22), (17, 64, -29), (18, 64, -29),
                                  (8, 0, 0), (8, 4, 0), (8, 5, -22)):
                io(ns, nr, count, rc, target)
            if flags & FAN_NONBLOCK:
                for count in (0, 1, 8, 23, 24, 4096):
                    io(ns, 0, count, -11, target)
            elif not target:
                io(ns, 0, 24, -95)
        finally:
            if target:
                os.close(target[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    allocate(ns, FID, 0, -28, full=True)
    allocate(ns, FID, 3, -22, full=True)
    allocate(ns, MNT, 0, -95)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    pollfd = (0xffff << 48) | (325 << 32)
    code.extend([f"movabs ${pollfd:#x}, %rax", f"movq %rax, {BASE + 83:#x}"])
    struct.pack_into("<Q", page, 83, 325 << 32)
    struct.pack_into("<I", page, 71, 0)
    calls = [
        (INIT, (0, 0), -1), (INIT, (NAME, 0), -22), (INIT, (FID, 3), -22),
        (INIT, (FID, 0), -28), (87, (BASE,), 0),
        (INIT | TAG, (TAG | FID | FAN_NONBLOCK | FAN_CLOEXEC, TAG | 2), 0),
        (72, (0, 1, 0), 1), (72, (0, 3, 0), 2 | NONBLOCK),
        (0, (0, BASE + 41, 24), -11), (1, (0, BASE, 3), -22),
        (17, (0, BASE, 3, 0), -29), (8, (0, 137, 1), 0),
        (16, (0, 21531, BASE + 71), 0), (7, (BASE + 83, 1, 0), 0),
        (32, (0,), 1), (3, (0,), 0), (0, (1, BASE + 1, 64), -11),
        (72, (1, 1), 0), (3, (1,), 0),
        (INIT, (DFID | NAME, 0), 0), (72, (0, 3, 0), 2), (3, (0,), 0),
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
    (output / "fanotify_init-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

