#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check close events across duplicated file descriptors and watch retirement."""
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
import test_disk_init_event_pwait as epwait
import test_disk_init_event_poll as ep
import test_disk_init_inotify_init as ino
import test_disk_init_inotify_watch as watch
import test_disk_init_inotify_oneshot as parent
from test_disk_init_credential_guest import check
from build_disk_init_inotify_close import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
ADD, REMOVE = 254, 255
ACCESS, MODIFY, OPEN, IGNORED = 1, 2, 32, 0x8000
CLOSE_WRITE, CLOSE_NOWRITE = 8, 16
CLOSE = CLOSE_WRITE | CLOSE_NOWRITE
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


def subscribe(ns, slot, mask, linux):
    name = create.lifetime.NAMES[1 - slot]
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    page[9:10+len(name)] = name + b"\0"
    at = event.data_at(slot + 1)
    inode = 2 - slot
    generation, = struct.unpack_from("<Q", ctx, event.data_at(inode) - 16)
    struct.pack_into("<4Q", ctx, at, 1, mask, inode, generation)
    if linux:
        libc, fd = linux
        buf = C.create_string_buffer(name)
        require(sem.syscall(libc, ADD, fd, C.addressof(buf), TAG | mask) == 1, "Linux close watch")
    sem.frame_check(ns, ADD, (TAG, BASE + 9, TAG | mask, MASK), page, page, ctx, 1)


def operation(ns, slot, nr, args, rc, *, final=0):
    # The independent baseline omits only the watch. It must produce the
    # same descriptor graph as the active operation, including all aliases.
    name = create.lifetime.NAMES[1 - slot]
    page = bytearray(frames.PAGE)
    page[9:10+len(name)] = name + b"\0"
    frame = frames.registers(TAG | nr, args)
    frame[5] = MASK
    ctx = bytearray(ns.ctx)
    at = event.data_at(slot + 1)
    wd, active = struct.unpack_from("<2Q", ctx, at)
    struct.pack_into("<Q", ctx, at + 8, 0)
    roots = (struct.pack("<20Q", *frame), page, ctx)
    buffers = [C.create_string_buffer(bytes(q), len(q)) for q in roots]
    argv = [part for buf in buffers for part in (C.byref(buf), len(buf))]
    require(ns.fn(*argv) == 0, "ordinary frame rejected")
    actual, = struct.unpack_from("<q", buffers[0].raw, 112)
    require(actual == rc and buffers[1].raw == page, f"ordinary {nr} returned {actual}")
    ctx[:] = buffers[2].raw
    struct.pack_into("<Q", ctx, at + 8, active)
    if final & active:
        watch.append(ctx, slot, wd, final)
        if active & ONESHOT:
            struct.pack_into("<Q", ctx, at + 8, 0)
            watch.append(ctx, slot, wd, IGNORED)
    sem.frame_check(ns, nr, args + (MASK,), page, page, ctx, rc)


def exercise(ns, slot, flags, mask, alias, linux):
    subscribe(ns, slot, mask, linux)
    endpoints = {}
    name = create.lifetime.NAMES[1 - slot]
    try:
        if linux:
            endpoints[1] = os.open(name, flags)
        operation(ns, slot, 2, (BASE + 9, flags, 0), 1)
        final = 1
        if alias:
            if linux:
                endpoints[2] = os.dup(endpoints[1])
            operation(ns, slot, 32, (TAG | 1, 0, 0), 2)
            if linux:
                os.close(endpoints.pop(alias))
            operation(ns, slot, 3, (TAG | alias, 0, 0), 0)
            ino.readiness(ns, slot=slot, linux=linux)
            ino.read(ns, 32, slot=slot, linux=linux)
            final = 3 - alias
        if linux:
            os.close(endpoints.pop(final))
        expected = CLOSE_WRITE if flags & 3 else CLOSE_NOWRITE
        operation(ns, slot, 3, (TAG | final, 0, 0), 0, final=expected)
        ino.readiness(ns, slot=slot, linux=linux)
        ino.read(ns, 32, slot=slot, linux=linux)
        watch.change(ns, slot, REMOVE, linux=linux)
        ino.read(ns, 32, slot=slot, linux=linux)
    finally:
        for remaining in endpoints.values():
            os.close(remaining)


def cases(ns, libc=None):
    for slot in (0, 1):
        for flags in (0, 1, 2):
            for mask in (CLOSE_WRITE, CLOSE_NOWRITE, CLOSE, CLOSE | ONESHOT):
                for alias in (0, 1, 2):
                    fd = watch.prepare(ns, slot, libc)
                    try:
                        if libc:
                            with open(create.lifetime.NAMES[1 - slot], "wb") as f:
                                f.write(b"content")
                        active = (libc, fd) if libc else None
                        exercise(ns, slot, flags, mask, alias, active)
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
    page[121:153] = watch.record(1, CLOSE_NOWRITE) + watch.record(1, CLOSE_WRITE)
    page[161:177] = watch.record(1, IGNORED)
    calls = [
        (87, (BASE,), 0), (ino.INIT1, (NONBLOCK,), 0),
        (ADD | TAG, (TAG, BASE + 8, TAG | CLOSE), 1),
        (2, (BASE + 8, 0, 0), 1), (32, (1,), 2), (3, (1,), 0),
        (0, (0, BASE + 101, 16), -11), (3 | TAG, (TAG | 2,), 0),
        (3, (2,), -9), (2, (BASE + 8, 2, 0), 1), (3, (1,), 0),
        (0, (0, BASE + 121, 32), 32), (REMOVE, (0, 1), 0),
        (0, (0, BASE + 161, 16), 16), (3, (0,), 0),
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
    (output / "inotify_close-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

