#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise FID marks and coalesced regular file events against Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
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
import test_disk_init_event_poll as ep
import test_disk_init_fanotify_init as parent
from test_disk_init_credential_guest import check
from build_disk_init_fanotify_mark import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
MARK, ADD, REMOVE, FLUSH, CWD = 301, 1, 2, 128, create.CWD
ACCESS, MODIFY, CLOSE_WRITE, CLOSE_NOWRITE, OPEN = 1, 2, 8, 16, 32
ALL, GROUP, SIZE = 59, parent.FID | parent.FAN_NONBLOCK, 52
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, MARK}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset(), metadata_only=frozenset()):
    return parent.selector_checks(library, extra=extra, metadata_only=metadata_only | {MARK})


def base(slot):
    return event.data_at(slot + 1)


def pending(ctx, slot):
    value, = struct.unpack_from("<Q", ctx, memfd.STATE + slot * 8)
    count = value - parent.MARKER
    require(count in (0, SIZE), "unexpected FID queue length")
    return count


def record(slot, mask, *, native=None):
    # File identity agrees with AT_HANDLE_FID, fsid with statfs.
    fsid, handle, pid = 1, struct.pack("<4I", 8, 1, 2 - slot, 0), 1
    if native:
        name = C.create_string_buffer(create.lifetime.NAMES[1 - slot])
        buf = C.create_string_buffer(struct.pack("<I", 8), 16)
        mount = C.c_int()
        require(sem.syscall(native, 303, CWD, C.addressof(name), C.addressof(buf),
                            C.addressof(mount), 512) == 0, "Linux AT_HANDLE_FID")
        info = C.create_string_buffer(120)
        require(sem.syscall(native, 137, C.addressof(name), C.addressof(info)) == 0, "Linux statfs")
        fsid, = struct.unpack_from("<Q", info.raw, 56)
        handle, pid = buf.raw, os.getpid()
    return struct.pack("<IBBHQiiBBHQ", SIZE, 3, 0, 24, mask, -1, pid, 1, 0, 28, fsid) + handle


def publish(ctx, slot, mask):
    pos = base(slot) + 64
    if pending(ctx, slot):
        old, = struct.unpack_from("<Q", ctx, pos + 8)
        mask |= old
    ctx[pos:pos + SIZE] = record(slot, mask)
    struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, parent.MARKER + SIZE)


def change(ns, slot, flags, mask, rc=0, *, linux=None, fd=0, dfd=CWD, real=None,
           path=None, ptr=BASE + 11):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    name = create.lifetime.NAMES[1 - slot] if path is None else path
    if BASE <= ptr <= BASE + 4095 - len(name):
        page[ptr - BASE:ptr - BASE + 1 + len(name)] = name + b"\0"
    if rc == 0:
        pos = base(slot) + 24
        if flags == FLUSH:
            struct.pack_into("<Q", ctx, pos, 0)
        else:
            inode = 2 - slot
            stamp, = struct.unpack_from("<Q", ctx, base(1 - slot) - 16)
            active, target, old = struct.unpack_from("<3Q", ctx, pos)
            prior = active if (target, old) == (inode, stamp) else 0
            updated = prior | mask if flags & ADD else prior & ~mask
            struct.pack_into("<3Q", ctx, pos, updated, inode, stamp)
    if linux:
        libc, desc = linux
        raw = C.create_string_buffer(name)
        address = C.addressof(raw) if ptr else 0
        directory = dfd if real is None else real
        got = sem.syscall(libc, MARK, desc if not fd else -1, flags, mask, directory, address)
        require(got == rc, f"Linux mark {flags} {mask} {name!r} got {got} expected {rc}")
    args = TAG | fd, TAG | flags, mask, TAG | dfd, ptr
    sem.frame_check(ns, MARK, args, page, page, ctx, rc)


def readiness(ns, slot, linux=None):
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
                "Linux fanotify poll")
    struct.pack_into("<iHH", page, 1, 0, 325, 0xffff)
    expected = page.copy()
    struct.pack_into("<H", expected, 7, mask)
    sem.frame_check(ns, 7, (BASE + 1, 1, 0, MASK), page, expected,
                    bytearray(ns.ctx), int(bool(mask)))


def read(ns, slot, count, linux=None, ptr=BASE + 7):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    expected = page.copy()
    valid = BASE <= ptr <= BASE + 4096 - SIZE
    if not pending(ctx, slot):
        rc = -11
    elif count < SIZE:
        rc = -22
    else:
        pos = base(slot) + 64
        mask, = struct.unpack_from("<Q", ctx, pos + 8)
        rc = SIZE if valid else -14
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, parent.MARKER)
        if valid:
            expected[ptr - BASE:ptr - BASE + SIZE] = ctx[pos:pos + SIZE]
    if linux:
        libc, fd = linux
        buf = C.create_string_buffer(bytes(page), len(page))
        require(not ptr or valid, "Linux FID read fixture")
        address = C.addressof(buf) + ptr - BASE if ptr else 0
        got = sem.syscall(libc, 0, fd, address, count)
        actual = expected.copy()
        if rc == SIZE:
            actual[ptr - BASE:ptr - BASE + SIZE] = record(slot, mask, native=libc)
        require(got == rc and buf.raw == actual, f"Linux FID read {count} got {got} expected {rc}")
    sem.frame_check(ns, 0, (TAG, ptr, count, 0), page, expected, ctx, rc)


def ordinary(ns, slot, nr, *, linux=None, real=None):
    name = create.lifetime.NAMES[1 - slot]
    page = bytearray(frames.PAGE)
    page[5:5+len(name)+1] = name + b"\0"
    page[31:34] = b"xyz"
    args = {2: (BASE + 5, 2, 0), 0: (1, BASE + 11, 3), 1: (1, BASE + 31, 3),
            3: (1, 0, 0)}[nr]
    event_mask = {2: OPEN, 0: ACCESS, 1: MODIFY, 3: CLOSE_WRITE}[nr]
    rc = 1 if nr == 2 else 0 if nr == 3 else 3
    expected = page.copy()
    if nr == 0:
        start = event.data_at(2 - slot)
        expected[11:14] = ns.ctx[start:start + 3]
    if linux:
        if nr == 2:
            real = os.open(name, os.O_RDWR)
        elif nr == 0:
            require(os.read(real, 3) == expected[11:14], "Linux watched bytes")
        elif nr == 3:
            os.close(real)
            real = None
        else:
            require(os.write(real, b"xyz") == 3, "Linux watched write")
    # Execute the same ordinary call without a subscription for a byte-exact
    # baseline of unrelated VFS state, then add only the expected queue delta.
    frame = frames.registers(TAG | nr, args)
    frame[5] = MASK
    ctx = bytearray(ns.ctx)
    at = base(slot) + 16
    _, mask, target, prior = struct.unpack_from("<4Q", ctx, at)
    version, = struct.unpack_from("<Q", ctx, event.data_at(2 - slot) - 16)
    linked = mask and target == 2 - slot and prior == version
    struct.pack_into("<Q", ctx, at + 8, 0)
    roots = (struct.pack("<20Q", *frame), page, ctx)
    buffers = [C.create_string_buffer(bytes(data), len(data)) for data in roots]
    argv = [part for buf in buffers for part in (C.byref(buf), len(buf))]
    require(ns.fn(*argv) == 0, "ordinary frame rejected")
    actual, = struct.unpack_from("<q", buffers[0].raw, 112)
    require(actual == rc and buffers[1].raw == expected, f"ordinary {nr} returned {actual}")
    ctx[:] = buffers[2].raw
    struct.pack_into("<Q", ctx, at + 8, mask)
    if linked:
        generation, = struct.unpack_from("<Q", ctx, event.data_at(2 - slot) - 16)
        struct.pack_into("<Q", ctx, at + 24, generation)
    if linked and mask & event_mask:
        publish(ctx, slot, event_mask)
    sem.frame_check(ns, nr, args + (MASK,), page, expected, ctx, rc)
    return real


def exercise(ns, slot, linux=None):
    change(ns, slot, ADD, 0, -22, linux=linux)
    change(ns, slot, ADD | REMOVE, OPEN, -22, linux=linux)
    change(ns, slot, ADD, 1 << 32, -22, linux=linux)
    change(ns, slot, ADD | 16, OPEN, -1, linux=linux)
    change(ns, slot, ADD | 256, OPEN, -1, linux=linux)
    change(ns, slot, ADD, OPEN, -9, fd=7, linux=linux)
    change(ns, slot, ADD, OPEN, -9, dfd=LOW, linux=linux)
    change(ns, slot, ADD, OPEN, -9, ptr=0, linux=linux)
    change(ns, slot, ADD, OPEN, -2, path=b"missing", linux=linux)
    change(ns, slot, REMOVE, OPEN, -2, linux=linux)
    change(ns, slot, ADD | 8, OPEN, -20, linux=linux)
    change(ns, slot, ADD | 4, OPEN, linux=linux)
    change(ns, slot, ADD, MODIFY | ACCESS, linux=linux)
    change(ns, slot, REMOVE, MODIFY, linux=linux)
    change(ns, slot, REMOVE, MODIFY, linux=linux)
    change(ns, slot, ADD, CLOSE_WRITE | MODIFY, linux=linux)
    real = ordinary(ns, slot, 2, linux=linux)
    try:
        ordinary(ns, slot, 0, linux=linux, real=real)
        ordinary(ns, slot, 1, linux=linux, real=real)
        ordinary(ns, slot, 1, linux=linux, real=real)
        real = ordinary(ns, slot, 3, linux=linux, real=real)
    finally:
        if real is not None:
            os.close(real)
    readiness(ns, slot, linux)
    change(ns, slot, FLUSH, 0, ptr=0, linux=linux)
    change(ns, slot, REMOVE, MODIFY, -2, linux=linux)
    for count in (0, 1, 23, 24, 51, 52, 64):
        read(ns, slot, count, linux)
    readiness(ns, slot, linux)
    real = ordinary(ns, slot, 2, linux=linux)
    try:
        readiness(ns, slot, linux)
        change(ns, slot, ADD, ALL, ptr=0, dfd=1, real=real, linux=linux)
        ordinary(ns, slot, 0, linux=linux, real=real)
        read(ns, slot, 64, linux, ptr=BASE + 4096 - SIZE)
        ordinary(ns, slot, 1, linux=linux, real=real)
        read(ns, slot, 64, linux, ptr=0)
        readiness(ns, slot, linux)
        real = ordinary(ns, slot, 3, linux=linux, real=real)
    finally:
        if real is not None:
            os.close(real)
    read(ns, slot, 4096, linux, ptr=BASE)
    change(ns, slot, REMOVE, ALL, linux=linux)
    change(ns, slot, REMOVE, ALL, -2, linux=linux)


def prepare(ns, slot, libc=None):
    target = parent.allocate(ns, GROUP, 0, slot=slot, linux=libc)
    struct.pack_into("<Q", ns.ctx, create.modes.MODES + (1 - slot) * 8, 0o100600)
    return target


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        prepare(ns, slot)
        exercise(ns, slot)
        prepare(ns, slot)
        for mask in range(1, 64):
            change(ns, slot, ADD, mask, -95 if mask & ~ALL else 0)
        for index in range(4020, 4097):
            rc = 0 if index + len(create.lifetime.NAMES[1 - slot]) < 4096 else -14
            change(ns, slot, ADD, OPEN, rc, ptr=BASE + index)
        prepare(ns, slot)
        change(ns, slot, ADD, ALL)
        at = base(1 - slot) - 16
        version, = struct.unpack_from("<Q", ns.ctx, at)
        struct.pack_into("<Q", ns.ctx, at, version + 1)
        ordinary(ns, slot, 2)
        readiness(ns, slot)
        change(ns, slot, REMOVE, ALL, -2)
        change(ns, slot, ADD, MODIFY)
        ordinary(ns, slot, 1)
        read(ns, slot, SIZE)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    before = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(tmp)
            for slot in (0, 1):
                target = prepare(ns, slot, libc)
                try:
                    at = base(1 - slot)
                    name = create.lifetime.NAMES[1 - slot]
                    with open(name, "wb") as f:
                        f.write(ns.ctx[at:at + 64])
                    exercise(ns, slot, target)
                finally:
                    os.close(target[1])
        finally:
            os.chdir(before)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<I", page, 101, SIZE)
    struct.pack_into("<I", page, 111, 0)
    page[121:121 + SIZE] = record(0, OPEN | CLOSE_NOWRITE)
    page[181:184] = b"alp"
    page[191:191 + SIZE] = record(0, MODIFY | ACCESS | CLOSE_WRITE)
    calls = [
        (87, (BASE,), 0), (parent.INIT, (GROUP, 0), 0),
        (MARK, (0, ADD, 0, CWD, BASE + 8), -22),
        (MARK, (0, ADD, OPEN, CWD, BASE), -2),
        (MARK | TAG, (TAG, TAG | ADD, OPEN, TAG | CWD, BASE + 8), 0),
        (MARK, (0, ADD, CLOSE_NOWRITE, CWD, BASE + 8), 0),
        (2, (BASE + 8, 0, 0), 1), (32, (1,), 2), (3, (1,), 0), (3, (2,), 0),
        (16, (0, 21531, BASE + 101), 0),
        (MARK, (0, FLUSH, 0, CWD, 0), 0),
        (0, (0, BASE + 121, 51), -22), (0, (0, BASE + 121, SIZE), SIZE),
        (16, (0, 21531, BASE + 111), 0),
        (2, (BASE + 8, 2, 0), 1), (MARK, (0, ADD, ALL, 1, 0), 0),
        (1, (1, BASE, 3), 3), (17, (1, BASE + 181, 3, 0), 3), (3, (1,), 0),
        (MARK, (0, REMOVE, ALL, CWD, BASE + 8), 0),
        (0, (0, BASE + 191, 256), SIZE), (0, (0, BASE + 191, 64), -11),
        (3, (0,), 0),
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
    (output / "fanotify_mark-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

