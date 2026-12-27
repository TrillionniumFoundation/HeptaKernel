#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check Linux getsockname and getpeername on unnamed stream pairs."""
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
import test_disk_init_socket_pair as parent
from test_disk_init_credential_guest import check
from build_disk_init_socket_names import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
LOCAL_NAME, PEER_NAME = 51, 52
PAGE = 4096
allocate, PAIR = parent.allocate, parent.PAIR
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, LOCAL_NAME, PEER_NAME}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def query(ns, nr, fd, length, *, ptr=BASE + 31, lenp=BASE + 55, other=False, linux=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    size_ok = epwait.mapped(lenp, 4)
    if size_ok:
        struct.pack_into("<I", page, lenp - BASE, length)
    expected = page.copy()
    if fd not in (0, 1):
        rc = -9
    elif other:
        rc = -88
    elif not size_ok:
        rc = -14
    elif length > 0x7fffffff:
        rc = -22
    else:
        width = min(2, length)
        struct.pack_into("<I", expected, lenp - BASE, 2)
        rc = 0
        if width:
            if epwait.mapped(ptr, width):
                expected[ptr - BASE:ptr - BASE + width] = b"\x01\x00"[:width]
            else:
                rc = -14
    if linux:
        libc, real = linux
        require(not ptr or epwait.mapped(ptr, 2), "Linux address")
        require(not lenp or size_ok, "Linux socklen")
        buf = C.create_string_buffer(bytes(page), len(page))
        addr = C.addressof(buf) + ptr - BASE if ptr else 0
        size = C.addressof(buf) + lenp - BASE if lenp else 0
        got = sem.syscall(libc, nr, real, addr, size)
        require(got == rc and buf.raw == expected, f"Linux {nr} {fd} {length} returned {got} expected {rc}")
    sem.frame_check(ns, nr, (TAG | fd, ptr, lenp, MASK), page, expected, ctx, rc)


def matrix(ns, slot, *, linux=None):
    pair = allocate(ns, slot=slot, linux=linux)
    endpoints = (LOCAL_NAME, PEER_NAME)
    try:
        for nr, fd in itertools.product(endpoints, (0, 1)):
            target = (linux, pair[fd]) if linux else None
            for length in (0, 1, 2, 3, 16, 110, 128, 255, 256, 65536, 0x7fffffff,
                           0x80000000, 0xffffffff):
                query(ns, nr, fd, length, linux=target)
            query(ns, nr, fd, 2, lenp=0, linux=target)
            query(ns, nr, fd, 0, ptr=0, linux=target)
            query(ns, nr, fd, 2, ptr=BASE + 57, linux=target)
            query(ns, nr, fd, 1, ptr=BASE + 55, linux=target)
            query(ns, nr, LOW, 2, ptr=0, lenp=0, linux=(linux, -1) if linux else None)
        struct.pack_into("<Q", ns.ctx, memfd.STATE + 8 * slot, 0)
        with open(os.devnull, "rb") as other:
            for nr in endpoints:
                query(ns, nr, 0, 2, ptr=0, lenp=0, other=True,
                      linux=(linux, other.fileno()) if linux else None)
    finally:
        if pair:
            os.close(pair[1])
            os.close(pair[0])


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        matrix(ns, slot)
        allocate(ns, slot=slot)
        for nr, fd, length in itertools.product((LOCAL_NAME, PEER_NAME), (0, 1), (0, 1, 2, LOW)):
            for p in (0, MASK, BASE - 1, BASE, *(BASE + off for off in range(PAGE - 5, PAGE + 1))):
                query(ns, nr, fd, length, lenp=p)
                query(ns, nr, fd, length, ptr=p)
            for delta in range(-3, 6):
                query(ns, nr, fd, length, ptr=BASE + 55 + delta)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for slot in (0, 1):
        matrix(ns, slot, linux=libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    struct.pack_into("<ii", page, 101, 0, 1)
    for pos, initial in ((119, 3), (127, 1), (135, 0), (143, -1), (151, 2)):
        code.append(f"movl ${initial}, {BASE + pos:#x}")
        struct.pack_into("<i", page, pos, -1 if initial < 0 else 2)
    page[169:171], page[177:179], page[185:187] = b"\x01\x00", b"\x01\xab", b"\x01\x00"
    code.append(f"movw $0xabcd, {BASE + 177:#x}")
    calls = [
        (LOCAL_NAME, (0, 0, 0), -9), (87, (BASE,), 0),
        (PAIR, (1, 1, 0, BASE + 101), 0),
        (LOCAL_NAME | TAG, (TAG, BASE + 169, BASE + 119), 0),
        (PEER_NAME, (1, BASE + 177, BASE + 127), 0),
        (PEER_NAME, (0, 0, BASE + 135), 0), (LOCAL_NAME, (1, 0, BASE + 143), -22),
        (LOCAL_NAME, (0, BASE + 169, 0), -14), (32, (1,), 2),
        (3, (0,), 0), (PEER_NAME, (2, BASE + 185, BASE + 151), 0),
        (PEER_NAME, (0, 0, 0), -9), (436, (1, 2, 0), 0),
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
    (output / "socket_names-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

