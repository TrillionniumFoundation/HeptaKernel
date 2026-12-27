#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare SOL_SOCKET options on Linux AF_UNIX stream pairs."""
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
import test_disk_init_socket_messages as parent
from test_disk_init_credential_guest import check
from build_disk_init_socket_options import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SET, GET = 54, 55
MUTABLE = (2, 5, 6, 9)
FIXED = {3: 1, 30: 0, 38: 0, 39: 1}
PAIR, allocate = parent.PAIR, parent.allocate
PAGE = 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, SET, GET}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def option(ns, slot, nr, fd, key, length, *, value=1, ptr=BASE + 19,
           lenp=BASE + 33, level=1, linux=None):
    set_value = nr == SET
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    at = event.data_at(slot + 1) + 24 + fd * 16 + key
    if set_value and epwait.mapped(ptr, 4):
        struct.pack_into("<I", page, ptr - BASE, value)
    if not set_value and epwait.mapped(lenp, 4):
        struct.pack_into("<I", page, lenp - BASE, length)
    expected = page.copy()
    if level != 1 or (key not in MUTABLE and key not in FIXED):
        rc = -95
    elif set_value:
        if length < 4 or length > 0x7fffffff:
            rc = -22
        elif not epwait.mapped(ptr, 4):
            rc = -14
        elif key in FIXED:
            rc = -92
        else:
            ctx[at] = int(value != 0)
            rc = 0
    elif not epwait.mapped(lenp, 4):
        rc = -14
    elif length > 0x7fffffff:
        rc = -22
    elif length and not epwait.mapped(ptr, min(length, 4)):
        rc = -14
    else:
        rc = 0
        actual = FIXED[key] if key in FIXED else ctx[at]
        size = min(length, 4)
        if size:
            expected[ptr - BASE:ptr - BASE + size] = struct.pack("<I", actual)[:size]
        struct.pack_into("<I", expected, lenp - BASE, size)
    args = TAG | fd, TAG | level, TAG | key, ptr, TAG | length if set_value else lenp
    if linux:
        libc, pair = linux
        require(not ptr or epwait.mapped(ptr, 4), "Linux option pointer")
        require(not lenp or epwait.mapped(lenp, 4), "Linux length pointer")
        buf = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(buf) + ptr - BASE if ptr else 0
        length_ptr = C.addressof(buf) + lenp - BASE if lenp else 0
        got = sem.syscall(libc, nr, pair[fd], args[1], args[2], address,
                          args[4] if set_value else length_ptr)
        require(got == rc and buf.raw == expected,
                f"Linux {nr} {key} {value} {length} got {got} expected {rc}")
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)


def exercise(ns, slot, libc=None):
    pair = allocate(ns, slot=slot, protocol=slot, linux=libc)
    linux = (libc, pair) if libc else None
    try:
        for fd, name in itertools.product((0, 1), (*MUTABLE, *FIXED)):
            for length in (0, 1, 2, 3, 4, 5, 8, 0x7fffffff, 0x80000000, LOW):
                option(ns, slot, GET, fd, name, length, linux=linux)
                option(ns, slot, SET, fd, name, length, linux=linux)
            option(ns, slot, GET, fd, name, 2, lenp=0, linux=linux)
            option(ns, slot, GET, fd, name, 4, ptr=0, linux=linux)
            option(ns, slot, GET, fd, name, 0, ptr=0, linux=linux)
            option(ns, slot, SET, fd, name, 4, ptr=0, linux=linux)
            for delta in range(-3, 4):
                option(ns, slot, GET, fd, name, 4, lenp=BASE + 19 + delta, linux=linux)
            if name in MUTABLE:
                for value in (0, 1, 2, 256, 65536, 1 << 24, 0x80000000, LOW, 0):
                    option(ns, slot, SET, fd, name, 4, value=value, linux=linux)
                    option(ns, slot, GET, fd, name, 4, linux=linux)
                    option(ns, slot, GET, 1 - fd, name, 4, linux=linux)
    finally:
        if pair:
            os.close(pair[1])
            os.close(pair[0])


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        exercise(ns, slot)
        for fd, nr in itertools.product((0, 1), (SET, GET)):
            option(ns, slot, nr, fd, LOW, 4)
            option(ns, slot, nr, fd, 2, 4, level=0)
            for p in (0, MASK, BASE - 1, BASE, *(BASE + i for i in range(PAGE - 5, PAGE + 1))):
                option(ns, slot, nr, fd, 2, 4, ptr=p)
                option(ns, slot, nr, fd, 2, 4, lenp=p)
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
    for at, initial in ((119, -1), (127, 8), (135, 1), (143, 4), (151, 4)):
        code.append(f"movl ${initial}, {BASE + at:#x}")
        struct.pack_into("<i", page, at, min(initial, 4))
    struct.pack_into("<I", page, 161, 1)
    page[169] = 0
    struct.pack_into("<I", page, 177, 1)
    struct.pack_into("<I", page, 185, 1)
    calls = [
        (SET, (0, 1, 9, 0, 0), -9), (87, (BASE,), 0),
        (PAIR, (1, 1, 0, BASE + 101), 0), (32, (0,), 2),
        (SET, (2, 1, 9, BASE + 119, 3), -22),
        (SET | TAG, (TAG | 2, TAG | 1, TAG | 9, BASE + 119, TAG | 4), 0),
        (GET, (0, 1, 9, BASE + 161, BASE + 127), 0),
        (GET, (1, 1, 9, BASE + 169, BASE + 135), 0),
        (GET, (1, 1, 39, BASE + 177, BASE + 143), 0),
        (GET, (2, 1, 3, BASE + 185, BASE + 151), 0),
        (SET, (2, 1, 3, BASE + 119, 4), -92),
        (GET, (0, 1, 9, 0, BASE + 119), -22),
        (GET, (2, 1, 9, 0, 0), -14), (436, (0, 2, 0), 0),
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
    (output / "socket_options-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

