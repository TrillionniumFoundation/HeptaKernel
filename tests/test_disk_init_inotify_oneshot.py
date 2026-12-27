#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check one-shot inotify lifetime with real file activity."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import copy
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
import test_disk_init_event_poll as ep
import test_disk_init_inotify_init as ino
import test_disk_init_inotify_watch as parent
from test_disk_init_credential_guest import check
from build_disk_init_inotify_oneshot import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
ADD, REMOVE = 254, 255
ACCESS, MODIFY, OPEN, IGNORED = 1, 2, 32, 0x8000
WATCHED = ACCESS | MODIFY | OPEN
ONESHOT = 0x80000000
MASK_ADD, MASK_CREATE, ONLYDIR = 0x20000000, 0x10000000, 0x01000000
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
MARKER, PAGE = 0x52000000, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def add(ns, slot, mask, *, linux=None):
    name = create.lifetime.NAMES[1 - slot]
    page = bytearray(frames.PAGE)
    page[9:10+len(name)] = name + b"\0"
    ctx = bytearray(ns.ctx)
    at = event.data_at(slot + 1)
    current, active = struct.unpack_from("<2Q", ctx, at)
    inode = 2 - slot
    version, = struct.unpack_from("<Q", ctx, event.data_at(inode) - 16)
    wd = current if active else current + 1
    keep = active if mask & MASK_ADD else 0
    stored = keep | (mask & (WATCHED | ONESHOT))
    struct.pack_into("<4Q", ctx, at, wd, stored, inode, version)
    if linux:
        libc, fd = linux
        buf = C.create_string_buffer(name)
        result = sem.syscall(libc, ADD, fd, C.addressof(buf), TAG | mask)
        require(result == wd, f"Linux one-shot {mask} returned {result} expected {wd}")
    sem.frame_check(ns, ADD, (TAG, BASE + 9, TAG | mask, MASK), page, page, ctx, wd)


def activity(ns, slot, nr, *, linux=None, real=None):
    start = event.data_at(slot + 1)
    wd, active = struct.unpack_from("<2Q", ns.ctx, start)
    if not active & ONESHOT:
        return parent.ordinary(ns, slot, nr, linux=linux, real=real)
    control = copy.copy(ns)
    control.ctx = bytearray(ns.ctx)
    struct.pack_into("<Q", control.ctx, start + 8, active & ~ONESHOT)
    real = parent.ordinary(control, slot, nr, linux=linux, real=real)
    ctx = control.ctx
    mask = {2: OPEN, 0: ACCESS, 1: MODIFY}[nr]
    if mask & active:
        struct.pack_into("<Q", ctx, start + 8, 0)
        parent.append(ctx, slot, wd, IGNORED)
    else:
        struct.pack_into("<Q", ctx, start + 8, active)
    name = create.lifetime.NAMES[1 - slot]
    page = bytearray(frames.PAGE)
    page[5:6+len(name)] = name + b"\0"
    page[31:34] = b"xyz"
    args = {2: (BASE + 5, 2, 0), 0: (1, BASE + 11, 3), 1: (1, BASE + 31, 3)}[nr]
    expected = page.copy()
    if nr == 0:
        pos = event.data_at(2 - slot)
        expected[11:14] = ns.ctx[pos:pos + 3]
    sem.frame_check(ns, nr, args + (MASK,), page, expected, ctx, 1 if nr == 2 else 3)
    return real


def exercise(ns, slot, mask, *, linux=None):
    add(ns, slot, mask | ONESHOT, linux=linux)
    if mask == MODIFY:
        add(ns, slot, MODIFY | MASK_ADD, linux=linux)
    real = activity(ns, slot, 2, linux=linux)
    try:
        ino.readiness(ns, slot=slot, linux=linux)
        activity(ns, slot, 0, linux=linux, real=real)
        ino.readiness(ns, slot=slot, linux=linux)
        activity(ns, slot, 1, linux=linux, real=real)
        activity(ns, slot, 1, linux=linux, real=real)
        ino.readiness(ns, slot=slot, linux=linux)
        parent.change(ns, slot, REMOVE, linux=linux)
        ino.read(ns, 16, slot=slot, linux=linux)
        ino.read(ns, 16, slot=slot, linux=linux)
        ino.read(ns, 32, slot=slot, linux=linux)
        add(ns, slot, MODIFY | ONESHOT, linux=linux)
        activity(ns, slot, 1, linux=linux, real=real)
        ino.read(ns, 32, slot=slot, linux=linux)
    finally:
        if real is not None:
            os.close(real)


def cases(ns, libc=None):
    for slot in (0, 1):
        for mask in (ACCESS, MODIFY, OPEN, ACCESS | OPEN, MODIFY | OPEN, WATCHED):
            fd = parent.prepare(ns, slot, libc)
            try:
                if libc:
                    at = event.data_at(2 - slot)
                    with open(create.lifetime.NAMES[1 - slot], "wb") as f:
                        f.write(ns.ctx[at:at + 64])
                exercise(ns, slot, mask, linux=(libc, fd) if libc else None)
            finally:
                if libc:
                    os.close(fd)


def host_checks(path):
    ns = create.sx.namespace(path)
    cases(ns)
    return {"frames": ns.calls}


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    before = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(tmp)
            cases(ns, libc)
        finally:
            os.chdir(before)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    page[121:153] = parent.record(1, OPEN) + parent.record(1, IGNORED)
    page[161:193] = parent.record(2, MODIFY) + parent.record(2, IGNORED)
    calls = [
        (87, (BASE,), 0), (ino.INIT1, (NONBLOCK,), 0),
        (ADD | TAG, (TAG, BASE + 8, TAG | ONESHOT | OPEN), 1),
        (2, (BASE + 8, 0, 0), 1), (3, (1,), 0),
        (2, (BASE + 8, 2, 0), 1), (REMOVE, (0, 1), -22),
        (0, (0, BASE + 121, 32), 32), (0, (0, BASE + 101, 16), -11),
        (ADD, (0, BASE + 8, ONESHOT | MODIFY), 2),
        (1, (1, BASE, 3), 3), (1, (1, BASE, 3), 3),
        (0, (0, BASE + 161, 32), 32), (REMOVE, (0, 2), -22),
        (0, (0, BASE + 101, 16), -11), (3, (1,), 0), (3, (0,), 0),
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
    (output / "inotify_oneshot-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

