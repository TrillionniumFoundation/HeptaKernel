#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare accept and accept4 without a pending AF_UNIX connection."""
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
import test_disk_init_socket_listen as parent
from test_disk_init_credential_guest import check
from build_disk_init_socket_accept import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
ACCEPT, ACCEPT4 = 43, 288
NONBLOCK, CLOEXEC = event.NONBLOCK, event.CLOEXEC
SOCKET, BIND, LISTEN = parent.SOCKET, parent.BIND, parent.LISTEN
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, ACCEPT, ACCEPT4}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def request(ns, nr, fd, flags, rc, target=None):
    page = bytearray(frames.PAGE)
    struct.pack_into("<I", page, 21, 110)
    if target:
        libc, descriptor = target
        buf = C.create_string_buffer(bytes(page), len(page))
        ptr = C.addressof(buf)
        got = sem.syscall(libc, nr, descriptor, ptr + 39, ptr + 21, TAG | flags)
        require(got == rc and buf.raw == page, f"Linux accept {nr} flags {flags} got {got} wanted {rc}")
    args = TAG | fd, BASE + 39, BASE + 21, TAG | flags
    sem.frame_check(ns, nr, args, page, page.copy(), bytearray(ns.ctx), rc)


def exercise(ns, libc=None):
    for slot in (0, 1):
        descriptor = parent.allocate(ns, slot=slot, linux=libc)
        target = (libc, descriptor) if libc else None
        try:
            for nr in (ACCEPT, ACCEPT4):
                request(ns, nr, LOW, 0, -9, (libc, -1) if libc else None)
                request(ns, nr, 0, 0, -22, target)
            name = b"\x01\x00\x00hepta-accept-" + struct.pack("<Q", os.getpid())
            parent.bind(ns, slot, 0, name, linux=target)
            request(ns, ACCEPT4, 0, NONBLOCK, -22, target)
            parent.listen(ns, slot, 4, target)
            for flags in (0, NONBLOCK, CLOEXEC, NONBLOCK | CLOEXEC, 1, LOW,
                          *(1 << n for n in range(32))):
                request(ns, ACCEPT, 0, flags, -11, target)
                rc = -22 if flags & ~(NONBLOCK | CLOEXEC) else -11
                request(ns, ACCEPT4, 0, flags, rc, target)
            parent.inspect(ns, slot, target)
            parent.parent.query(ns, 0, name, 110, linux=target)
        finally:
            if libc:
                os.close(descriptor)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    parent.allocate(ns, flags=0)
    parent.bind(ns, 0, 0, b"\x01\x00\x00waiting")
    parent.listen(ns, 0, 0)
    request(ns, ACCEPT, 0, 0, -95)
    request(ns, ACCEPT4, 0, NONBLOCK, -95)
    request(ns, ACCEPT4, 0, 1, -22)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    code.extend([f"movabs $0x6300620061000001, %rax", f"movq %rax, {BASE + 105:#x}",
                 f"movl $110, {BASE + 117:#x}", f"movl $4, {BASE + 127:#x}"])
    struct.pack_into("<Q", page, 105, 0x6300620061000001)
    struct.pack_into("<I", page, 117, 110)
    struct.pack_into("<I", page, 127, 4)
    struct.pack_into("<I", page, 137, 1)
    calls = [
        (ACCEPT4, (0, 0, 0, 0), -9), (87, (BASE,), 0),
        (SOCKET, (1, 1 | NONBLOCK, 0), 0), (ACCEPT, (0, 0, 0), -22),
        (BIND, (0, BASE + 105, 8), 0), (ACCEPT4, (0, 0, 0, NONBLOCK), -22),
        (LISTEN, (0, 4), 0), (32, (0,), 1), (3, (0,), 0),
        (ACCEPT | TAG, (TAG | 1, BASE + 149, BASE + 117, MASK), -11),
        (ACCEPT4, (1, BASE + 149, BASE + 117, 1), -22),
        (ACCEPT4, (1, 0, 0, TAG | NONBLOCK | CLOEXEC), -11),
        (55, (1, 1, 30, BASE + 137, BASE + 127), 0), (3, (1,), 0),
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
    (output / "socket_accept-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

