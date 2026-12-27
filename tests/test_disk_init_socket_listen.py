#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Linux abstract UNIX stream listen and poll transitions."""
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
import test_disk_init_socket_bind as parent
import test_disk_init_socket_shutdown as shut
from test_disk_init_credential_guest import check
from build_disk_init_socket_listen import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
LISTEN, SOCKET, BIND = 50, parent.SOCKET, parent.BIND
allocate, bind = parent.parent.allocate, parent.bind
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, LISTEN}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def listen(ns, slot, backlog, target=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    start = event.data_at(slot + 1)
    rc = -22
    if ctx[start + 56]:
        struct.pack_into("<Q", ctx, start + 48, 1 + min(backlog & LOW, 4096))
        rc = 0
    if target:
        libc, descriptor = target
        got = sem.syscall(libc, LISTEN, descriptor, TAG | backlog)
        require(got == rc, f"Linux listen {backlog} returned {got} wanted {rc}")
    sem.frame_check(ns, LISTEN, (TAG, TAG | backlog, MASK, MASK), page, page.copy(), ctx, rc)


def inspect(ns, slot, target=None):
    page = bytearray(frames.PAGE)
    start = event.data_at(slot + 1)
    serving = int(bool(struct.unpack_from("<Q", ns.ctx, start + 48)[0]))
    struct.pack_into("<I", page, 7, 11)
    expected = page.copy()
    struct.pack_into("<I", expected, 7, 4)
    struct.pack_into("<I", expected, 19, serving)
    if target:
        libc, descriptor = target
        output = C.create_string_buffer(bytes(page), len(page))
        ptr = C.addressof(output)
        got = sem.syscall(libc, 55, descriptor, 1, 30, ptr + 19, ptr + 7)
        require(got == 0 and output.raw == expected, "Linux SO_ACCEPTCONN")
    sem.frame_check(ns, 55, (TAG, 1, 30, BASE + 19, BASE + 7), page, expected, bytearray(ns.ctx), 0)
    shutdown = ns.ctx[start + 16]
    ready = (8257 if shutdown & 1 else 0) | (0 if serving else 772)
    mandatory = 16 if not serving or shutdown == 3 else 0
    for interest in (0, 65, 260, 9029):
        mask = mandatory | (ready & interest)
        struct.pack_into("<iHH", page, 9, 0, interest, 0xffff)
        expected = page.copy()
        struct.pack_into("<H", expected, 15, mask)
        if target:
            output = C.create_string_buffer(struct.pack("<iHH", descriptor, interest, 0xffff), 8)
            got = sem.syscall(libc, 7, C.addressof(output), 1, 0)
            require(got == int(bool(mask)) and output.raw[6:] == expected[15:17],
                    f"Linux listener poll interest {interest} active {serving}")
        sem.frame_check(ns, 7, (BASE + 9, 1, 0, MASK), page, expected, bytearray(ns.ctx), int(bool(mask)))


def exercise(ns, libc=None):
    for slot, how, flags in itertools.product((0, 1), (None, 0, 1, 2), (0, event.NONBLOCK)):
        fd = allocate(ns, slot=slot, flags=flags, linux=libc)
        target = (libc, fd) if libc else None
        try:
            listen(ns, slot, 1, target)
            inspect(ns, slot, target)
            name = b"\x01\x00\x00hepta-listen-" + struct.pack("<Q", os.getpid())
            bind(ns, slot, 0, name, linux=target)
            inspect(ns, slot, target)
            for backlog in (0, 1, 2, 255, 4095, 4096, 4097, 0x7fffffff, 0x80000000, LOW):
                listen(ns, slot, backlog, target)
                inspect(ns, slot, target)
            if how is not None:
                shut.shutdown(ns, slot, 0, how, (libc, (fd,)) if libc else None)
                inspect(ns, slot, target)
            parent.query(ns, 0, name, 110, linux=target)
        finally:
            if libc:
                os.close(fd)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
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
                 f"movl $4, {BASE + 121:#x}", f"movl $4, {BASE + 131:#x}"])
    struct.pack_into("<Q", page, 105, 0x6300620061000001)
    struct.pack_into("<I", page, 121, 4)
    struct.pack_into("<I", page, 131, 4)
    struct.pack_into("<I", page, 141, 0)
    struct.pack_into("<I", page, 151, 1)
    for at, mask in ((161, 788), (177, 0), (193, 8273)):
        raw = 9029 << 32
        code.extend([f"movabs ${raw:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<iHH", page, at, 0, 9029, mask)
    calls = [
        (LISTEN, (0, 1), -9), (87, (BASE,), 0), (SOCKET, (1, 1, 0), 0),
        (LISTEN, (0, 1), -22), (BIND, (0, BASE + 105, 8), 0),
        (55, (0, 1, 30, BASE + 141, BASE + 121), 0),
        (7, (BASE + 161, 1, 0), 1), (32, (0,), 1),
        (LISTEN | TAG, (TAG | 1, TAG), 0),
        (55, (0, 1, 30, BASE + 151, BASE + 131), 0),
        (7, (BASE + 177, 1, 0), 0), (LISTEN, (0, LOW), 0),
        (shut.SHUTDOWN, (1, 2), 0), (7, (BASE + 193, 1, 0), 1),
        (436, (0, 1, 0), 0),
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
    (output / "socket_listen-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

