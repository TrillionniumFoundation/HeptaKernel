#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify opening and inspecting a root directory through the file graph."""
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
import tempfile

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
import test_disk_init_pidfd_getfd as parent
from test_disk_init_credential_guest import check
from build_disk_init_root_open import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OPEN, OPENAT, FSTAT = 2, 257, 5
ROOT_TAG, ROOT_ID = 0x59000000, 11
DIRECTORY, LARGEFILE, CWD = os.O_DIRECTORY, 32768, create.CWD
CLOEXEC, NONBLOCK = event.CLOEXEC, event.NONBLOCK
mq = parent.mq
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def open_root(ns, slot, nr, name, flags, rc, *, libc=None, ptr=BASE + 17):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    index = ptr - BASE
    page[index:index + 2] = name + b"\0"
    directory = CWD if name == b"." else LOW
    args = ((TAG | directory, ptr, TAG | flags, MASK) if nr == OPENAT else
            (ptr, TAG | flags, MASK, MASK))
    if rc >= 0:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32 * rc, 1, rc + 1, 1, 0)
        struct.pack_into("<2Q", ctx, graph + 256 + 16 * rc, 1, int(bool(flags & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384 + 48 * rc, 1, slot + 1, 0, 1, 0, 1)
        start = event.data_at(slot + 1) - 16
        generation, = struct.unpack_from("<Q", ctx, start)
        struct.pack_into("<2Q4096x", ctx, start, generation + 1, 0)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, ROOT_TAG)
        struct.pack_into("<Q", ctx, event.STATUS + 8 * rc, flags & NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    sem.frame_check(ns, nr, args, page, page, ctx, rc)
    if libc:
        path = name if name == b"." else os.getcwdb()
        value = C.create_string_buffer(path)
        address = C.addressof(value)
        inputs = (TAG | directory, address, TAG | flags) if nr == OPENAT else (address, TAG | flags)
        got = sem.syscall(libc, nr, *inputs, 0)
        require(got >= 0, f"Linux open directory {nr} {flags} got {got}")
        return libc, got
    return None


def record():
    data = bytearray(144)
    struct.pack_into("<QQQI", data, 0, 1, ROOT_ID, 2, 0o40755)
    struct.pack_into("<qq", data, 48, 96, 4096)
    return data


def inspect(ns, fd, ptr, target=None):
    page = bytearray(frames.PAGE)
    expected = page.copy()
    ok = epwait.mapped(ptr, 144)
    if ok:
        expected[ptr - BASE:ptr - BASE + 144] = record()
    if target:
        libc, desc = target
        data = C.create_string_buffer(bytes(page), len(page))
        at = C.addressof(data) + ptr - BASE if ok else 0
        rc = sem.syscall(libc, FSTAT, desc, at)
        require(rc == (0 if ok else -14), "Linux directory fstat result")
        if ok:
            info = os.stat(".")
            dev, ino, links, mode = struct.unpack_from("<QQQI", data.raw, ptr - BASE)
            require((dev, ino, links, mode) == (info.st_dev, info.st_ino, 2, 0o40755),
                    "Linux directory record")
            size, block = struct.unpack_from("<qq", data.raw, ptr - BASE + 48)
            require((size, block) == (info.st_size, 4096), "Linux directory dimensions")
    sem.frame_check(ns, FSTAT, (TAG | fd, ptr, MASK, MASK), page, expected,
                    bytearray(ns.ctx), 0 if ok else -14)


def flags_at(ns, fd, flags, target=None):
    page = bytearray(frames.PAGE)
    for cmd, rc in ((1, int(bool(flags & CLOEXEC))), (3, DIRECTORY | LARGEFILE | (flags & NONBLOCK))):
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


def seek(ns, fd, offset, whence, rc, target=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    if rc >= 0:
        obj, = struct.unpack_from("<Q", ctx, create.GRAPH + 32 * fd + 8)
        struct.pack_into("<Q", ctx, create.GRAPH + 400 + 48 * (obj - 1), rc)
    args = TAG | fd, offset & MASK, TAG | whence, MASK
    if target:
        libc, desc = target
        got = sem.syscall(libc, 8, desc, *args[1:3])
        require(got == rc, f"Linux directory seek {offset} {whence} got {got} expected {rc}")
    sem.frame_check(ns, 8, args, page, page, ctx, rc)


def exercise(ns, libc=None):
    for slot, nr, name, extra in itertools.product((0, 1), (OPEN, OPENAT), (b".", b"/"),
                                                  (0, NONBLOCK, CLOEXEC, NONBLOCK | CLOEXEC | LARGEFILE)):
        mq.prepare(ns, (slot,))
        flags = DIRECTORY | extra
        ptr = BASE + 4094 if slot else BASE + 11
        target = open_root(ns, slot, nr, name, flags, 0, ptr=ptr, libc=libc)
        try:
            flags_at(ns, 0, flags, target)
            for pos in (0, BASE + 17, BASE + 3952):
                inspect(ns, 0, pos, target)
            for op, result in ((0, -21), (1, -9), (17, -21), (18, -9)):
                page = bytearray(frames.PAGE)
                if target:
                    buf = C.create_string_buffer(bytes(page), len(page))
                    got = sem.syscall(libc, op, target[1], C.addressof(buf), 8, 0)
                    require(got == result and buf.raw == page, f"Linux directory I/O {op} got {got}")
                sem.frame_check(ns, op, (TAG, BASE, 8, 0), page, page, bytearray(ns.ctx), result)
            for off, whence, rc in ((0, 1, 0), (-1, 0, -22), (3, 0, 3), (-2, 1, 1),
                                    (0, 1, 1), (0, 0, 0), (1, 5, -22)):
                seek(ns, 0, off, whence, rc, target)
        finally:
            if target:
                os.close(target[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    mq.prepare(ns, ())
    open_root(ns, 0, OPENAT, b".", DIRECTORY, -28)
    mq.prepare(ns, (0, 1))
    open_root(ns, 0, OPEN, b"/", DIRECTORY, 0)
    open_root(ns, 1, OPENAT, b".", DIRECTORY | CLOEXEC, 1)
    seek(ns, 0, 3, 0, 3)
    seek(ns, 1, 0, 1, 0)
    inspect(ns, 1, BASE + 3953)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    previous = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o755)
        os.chdir(tmp)
        try:
            exercise(ns, libc)
        finally:
            os.chdir(previous)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    code.extend(["movw $46, 0x600039", "movw $47, 0x60003b"])
    page[57:61] = b".\0/\0"
    page[303:447] = record()
    calls = [
        (87, (BASE,), 0),
        (OPENAT, (CWD, BASE + 57, DIRECTORY | CLOEXEC | NONBLOCK, 0), 0),
        (72, (0, 1), 1), (72, (0, 3), DIRECTORY | LARGEFILE | NONBLOCK),
        (FSTAT, (0, BASE + 303), 0), (32, (0,), 1), (8, (1, 7, 0), 7),
        (8, (0, MASK - 2, 1), 4), (3, (0,), 0), (8, (1, 0, 1), 4),
        (0, (1, BASE, 8), -21), (1, (1, BASE, 8), -9), (3, (1,), 0),
        (OPEN, (BASE + 59, DIRECTORY, 0), 0), (8, (0, 0, 1), 0), (3, (0,), 0),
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
    (output / "root_open-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

