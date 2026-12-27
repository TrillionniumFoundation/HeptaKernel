#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify distinct Linux socket endpoint stat records through aliases."""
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
import test_disk_init_socket_options as parent
import test_disk_init_socket_messages as data
import test_disk_init_socket_shutdown as shut
from test_disk_init_credential_guest import check
from build_disk_init_socket_stat import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
FSTAT, PAIR, allocate = 5, parent.PAIR, parent.allocate
PAGE = 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def record(slot, fd):
    data = bytearray(144)
    struct.pack_into("<QQQI", data, 0, 10, 12 + 2 * slot + fd, 1, 0o140777)
    struct.pack_into("<q", data, 56, 4096)
    return data


def inspect(ns, slot, fd, *, ptr=BASE + 17, linux=None):
    page = bytearray(frames.PAGE)
    expected = page.copy()
    rc = -14
    if epwait.mapped(ptr, 144):
        rc = 0
        expected[ptr - BASE:ptr - BASE + 144] = record(slot, fd)
    if linux:
        libc, pair = linux
        require(not ptr or not rc, "Linux stat span")
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf) + ptr - BASE if ptr else 0
        got = sem.syscall(libc, FSTAT, pair[fd], address)
        require(got == rc, f"Linux fstat {ptr} got {got}")
        actual = bytearray(buf.raw)
        if not got:
            pos = ptr - BASE
            local, peer = os.fstat(pair[fd]), os.fstat(pair[1 - fd])
            require(local.st_ino != peer.st_ino and local.st_dev == peer.st_dev,
                    "Linux endpoint identity")
            dev, ino = struct.unpack_from("<QQ", actual, pos)
            uid, gid = struct.unpack_from("<II", actual, pos + 28)
            require((dev, ino, uid, gid) == (local.st_dev, local.st_ino, os.geteuid(), os.getegid()),
                    "Linux socket owner and identity")
            struct.pack_into("<QQ", actual, pos, 10, 12 + 2 * slot + fd)
            struct.pack_into("<II", actual, pos + 28, 0, 0)
        require(actual == expected, "Linux struct stat")
    sem.frame_check(ns, FSTAT, (TAG | fd, ptr, MASK, MASK), page,
                    expected, bytearray(ns.ctx), rc)


def exercise(ns, slot, libc=None):
    pair = allocate(ns, slot=slot, linux=libc)
    linux = (libc, pair) if libc else None
    try:
        for fd in (0, 1):
            for p in (0, BASE, BASE + 7, BASE + PAGE - 144):
                inspect(ns, slot, fd, ptr=p, linux=linux)
            data.message(ns, slot, data.SEND, fd, 31, linux=linux)
            inspect(ns, slot, 1 - fd, linux=linux)
            shut.shutdown(ns, slot, fd, 1, linux)
            inspect(ns, slot, fd, linux=linux)
    finally:
        if pair:
            os.close(pair[1])
            os.close(pair[0])


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        exercise(ns, slot)
        for fd in (0, 1):
            inspect(ns, slot, fd, ptr=MASK)
            inspect(ns, slot, fd, ptr=BASE - 1)
            for i in range(PAGE - 150, PAGE + 1):
                inspect(ns, slot, fd, ptr=BASE + i)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for slot in (0, 1):
        exercise(ns, slot, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<ii", page, 101, 0, 1)
    for pos, side in ((121, 0), (271, 1), (421, 1), (571, 0)):
        page[pos:pos + 144] = record(0, side)
    calls = [
        (87, (BASE,), 0), (PAIR, (1, 1, 0, BASE + 101), 0),
        (FSTAT | TAG, (TAG, BASE + 121), 0),
        (FSTAT, (1, BASE + 271), 0), (32, (1,), 2), (3, (1,), 0),
        (1, (0, BASE, 5), 5), (FSTAT, (2, BASE + 421), 0),
        (FSTAT, (2, BASE + PAGE - 143), -14),
        (3, (2,), 0), (FSTAT, (0, BASE + 571), 0), (3, (0,), 0),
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
    (output / "socket_stat-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

