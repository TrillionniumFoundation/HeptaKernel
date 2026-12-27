#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check inotify watches, file activity, explicit removal and event ordering."""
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
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_counter as event
import test_disk_init_event_pwait as epwait
import test_disk_init_event_poll as ep
import test_disk_init_inotify_init as parent
from test_disk_init_credential_guest import check
from build_disk_init_inotify_watch import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
ADD, REMOVE = 254, 255
ACCESS, MODIFY, OPEN, IGNORED = 1, 2, 32, 0x8000
WATCHED = ACCESS | MODIFY | OPEN
MASK_ADD, MASK_CREATE, ONLYDIR = 0x20000000, 0x10000000, 0x01000000
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
MARKER, PAGE = 0x52000000, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, ADD, REMOVE}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def record(wd, mask):
    return struct.pack("<iIII", wd, mask, 0, 0)


def append(ctx, slot, wd, mask):
    size = parent.pending(ctx, slot)
    start = event.data_at(slot + 1) + 64
    data = ctx[start:start + size]
    if size == 4032:
        return
    item = record(wd, mask) if size < 4016 else record(-1, 0x4000)
    if not data.endswith(item):
        parent.seed(ctx, slot, data + item)


def change(ns, slot, nr, mask=OPEN, wd=1, *, path=None, ptr=BASE + 9, fd=0, linux=None):
    name = create.lifetime.NAMES[1 - slot]
    if path is None:
        path = name
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    start = event.data_at(slot + 1)
    current, active, target, version = struct.unpack_from("<4Q", ctx, start)
    ident = 2 - slot
    generation, = struct.unpack_from("<Q", ctx, event.data_at(ident) - 16)
    if epwait.mapped(ptr, len(path) + 1):
        page[ptr - BASE:ptr - BASE + len(path) + 1] = path + b"\0"
    if nr == ADD and (not mask or mask & ~0xf700efff):
        rc = -22
    elif fd:
        rc = -9
    elif nr == REMOVE:
        if active and wd == current:
            rc = 0
            struct.pack_into("<Q", ctx, start + 8, 0)
            append(ctx, slot, wd, IGNORED)
        else:
            rc = -22
    elif mask & MASK_ADD and mask & MASK_CREATE:
        rc = -22
    elif not epwait.mapped(ptr, len(path) + 1):
        rc = -14
    elif path != name:
        rc = -2
    elif mask & ONLYDIR:
        rc = -20
    elif not mask & WATCHED or mask & ~0x33000023:
        rc = -95
    elif active and (target != ident or generation != version):
        rc = -28
    elif active and mask & MASK_CREATE:
        rc = -17
    else:
        rc = current if active else current + 1
        saved = (active if mask & MASK_ADD else 0) | (mask & WATCHED)
        struct.pack_into("<4Q", ctx, start, rc, saved, ident, generation)
    if linux:
        libc, descriptor = linux
        require(rc != -95 and (not ptr or epwait.mapped(ptr, len(path) + 1)), "Linux watch scope")
        native = descriptor if fd == 0 else -1
        buf = C.create_string_buffer(path)
        raw = C.addressof(buf) if ptr else 0
        got = sem.syscall(libc, nr, native, raw if nr == ADD else TAG | wd, TAG | mask)
        require(got == rc, f"Linux inotify {nr} {mask} {wd} got {got} expected {rc}")
    args = (TAG | fd, ptr if nr == ADD else TAG | wd, TAG | mask, MASK)
    sem.frame_check(ns, nr, args, page, page, ctx, rc)


def ordinary(ns, slot, nr, *, linux=None, real=None):
    name = create.lifetime.NAMES[1 - slot]
    page = bytearray(frames.PAGE)
    page[5:5+len(name)+1] = name + b"\0"
    page[31:34] = b"xyz"
    args = {2: (BASE + 5, 2, 0), 0: (1, BASE + 11, 3), 1: (1, BASE + 31, 3)}[nr]
    event_mask = {2: OPEN, 0: ACCESS, 1: MODIFY}[nr]
    rc = 1 if nr == 2 else 3
    expected = page.copy()
    if nr == 0:
        start = event.data_at(2 - slot)
        expected[11:14] = ns.ctx[start:start + 3]
    if linux:
        if nr == 2:
            real = os.open(name, os.O_RDWR)
        elif nr == 0:
            require(os.read(real, 3) == expected[11:14], "Linux watched bytes")
        else:
            require(os.write(real, b"xyz") == 3, "Linux watched write")
    # Execute the same ordinary call without a subscription for a byte-exact
    # baseline of unrelated VFS state, then add only the expected queue delta.
    frame = frames.registers(TAG | nr, args)
    frame[5] = MASK
    ctx = bytearray(ns.ctx)
    at = event.data_at(slot + 1)
    wd, mask, target, prior = struct.unpack_from("<4Q", ctx, at)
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
        append(ctx, slot, wd, event_mask)
    sem.frame_check(ns, nr, args + (MASK,), page, expected, ctx, rc)
    return real


def exercise(ns, slot, *, linux=None):
    change(ns, slot, REMOVE, linux=linux)
    change(ns, slot, ADD, 0, linux=linux)
    change(ns, slot, ADD, fd=7, linux=linux)
    change(ns, slot, ADD, ptr=0, linux=linux)
    change(ns, slot, ADD, path=b"missing", linux=linux)
    change(ns, slot, ADD, OPEN | ONLYDIR, linux=linux)
    change(ns, slot, ADD, OPEN | MASK_ADD | MASK_CREATE, linux=linux)
    change(ns, slot, ADD, OPEN, linux=linux)
    change(ns, slot, ADD, MODIFY | MASK_CREATE, linux=linux)
    change(ns, slot, ADD, MODIFY | ACCESS | MASK_ADD, linux=linux)
    real = ordinary(ns, slot, 2, linux=linux)
    try:
        ordinary(ns, slot, 0, linux=linux, real=real)
        ordinary(ns, slot, 1, linux=linux, real=real)
        ordinary(ns, slot, 1, linux=linux, real=real)
    finally:
        if real is not None:
            os.close(real)
    parent.readiness(ns, slot=slot, linux=linux)
    change(ns, slot, REMOVE, wd=2, linux=linux)
    change(ns, slot, REMOVE, linux=linux)
    change(ns, slot, REMOVE, linux=linux)
    parent.readiness(ns, slot=slot, linux=linux)
    parent.read(ns, 15, slot=slot, linux=linux)
    parent.read(ns, 31, slot=slot, linux=linux)
    parent.read(ns, 64, slot=slot, linux=linux)
    parent.read(ns, 64, slot=slot, linux=linux)
    change(ns, slot, ADD, OPEN, linux=linux)
    change(ns, slot, REMOVE, wd=2, linux=linux)
    parent.read(ns, 64, slot=slot, linux=linux)


def prepare(ns, slot, libc=None):
    fd = parent.allocate(ns, slot=slot, linux=libc)
    struct.pack_into("<Q", ns.ctx, create.modes.MODES + (1 - slot) * 8, 0o100600)
    return fd


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        prepare(ns, slot)
        exercise(ns, slot)
        prepare(ns, slot)
        for mask in (0, 1, 2, 32, 35, 0x40, 0x4000020, 0x1000, MASK_CREATE | OPEN):
            change(ns, slot, ADD, mask)
        for offset in range(PAGE - 64, PAGE + 1):
            change(ns, slot, ADD, OPEN, ptr=BASE + offset)
        prepare(ns, slot)
        change(ns, slot, ADD, WATCHED)
        # Slot reuse must not send activity to a watch for an earlier inode.
        version_at = event.data_at(2 - slot) - 16
        version, = struct.unpack_from("<Q", ns.ctx, version_at)
        struct.pack_into("<Q", ns.ctx, version_at, version + 1)
        ordinary(ns, slot, 2)
        ordinary(ns, slot, 1)
        parent.readiness(ns, slot=slot)
        prepare(ns, slot)
        for wd in range(1, 260):
            change(ns, slot, ADD)
            change(ns, slot, REMOVE, wd=wd)
        parent.read(ns, 4032, slot=slot)
    return {"frames": ns.calls}


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    before = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(tmp)
            for slot in (0, 1):
                fd = prepare(ns, slot, libc)
                try:
                    at = event.data_at(2 - slot)
                    name = create.lifetime.NAMES[1 - slot]
                    with open(name, "wb") as f:
                        f.write(ns.ctx[at:at + 64])
                    exercise(ns, slot, linux=(libc, fd))
                finally:
                    os.close(fd)
        finally:
            os.chdir(before)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<I", page, 101, 16)
    struct.pack_into("<I", page, 111, 32)
    page[121:153] = record(1, OPEN) + record(1, IGNORED)
    page[161:177] = record(2, IGNORED)
    page[181:184] = b"alp"
    page[191:239] = record(3, MODIFY) + record(3, ACCESS) + record(3, IGNORED)
    calls = [
        (87, (BASE,), 0), (parent.INIT1, (NONBLOCK,), 0),
        (ADD, (0, BASE + 8, 0), -22), (ADD, (0, BASE, OPEN), -2),
        (ADD | TAG, (TAG, BASE + 8, TAG | OPEN), 1),
        (ADD, (0, BASE + 8, MASK_CREATE | OPEN), -17),
        (2, (BASE + 8, 0, 0), 1), (3, (1,), 0),
        (2, (BASE + 8, 0, 0), 1), (3, (1,), 0),
        (16, (0, 21531, BASE + 101), 0),
        (REMOVE, (0, 2), -22), (REMOVE | TAG, (TAG, TAG | 1), 0),
        (16, (0, 21531, BASE + 111), 0), (0, (0, BASE + 121, 15), -22),
        (0, (0, BASE + 121, 32), 32), (0, (0, BASE + 153, 16), -11),
        (ADD, (0, BASE + 8, OPEN), 2), (REMOVE, (0, 2), 0),
        (0, (0, BASE + 161, 16), 16),
        (ADD, (0, BASE + 8, MODIFY | ACCESS), 3),
        (2, (BASE + 8, 2, 0), 1), (1, (1, BASE, 3), 3),
        (17, (1, BASE + 181, 3, 0), 3), (REMOVE, (0, 3), 0),
        (0, (0, BASE + 191, 48), 48), (3, (1,), 0), (3, (0,), 0),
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
    (output / "inotify_watch-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

