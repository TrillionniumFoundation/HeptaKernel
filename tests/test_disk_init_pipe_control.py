#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare pipe controls and queue depth with Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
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
import test_disk_init_pipe_pair as pair
import test_disk_init_pipe_vmsplice as parent
from test_disk_init_credential_guest import check
from build_disk_init_pipe_control import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
IOCTL, FCNTL = 16, 72
SET_SIZE, GET_SIZE, FIONREAD = 1031, 1032, 21531
NONBLOCK = event.NONBLOCK
PAGE = 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks, selector_checks = parent.abi_checks, parent.selector_checks


def query(ns, fd, cmd, value, *, slot=0, linux=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    expected = page.copy()
    _, count = pair.state(ctx, slot)
    if cmd == FIONREAD:
        nr, arg = IOCTL, value
        if epwait.mapped(value, 4):
            struct.pack_into("<I", expected, value - BASE, count)
            rc = 0
        else:
            rc = -14
    else:
        nr, arg = FCNTL, TAG | value
        if cmd == GET_SIZE or value <= PAGE:
            rc = PAGE
        elif value > 1 << 31:
            rc = -22
        else:
            rc = -95
    if linux:
        libc, descriptors = linux
        require(rc != -95, "bounded Linux pipe capacity")
        buf = C.create_string_buffer(bytes(page), len(page))
        native = arg
        if nr == IOCTL and value:
            require(epwait.mapped(value, 4), "Linux output span")
            native = C.addressof(buf) + value - BASE
        got = sem.syscall(libc, nr, descriptors[fd], TAG | cmd, native)
        require(got == rc and buf.raw == expected, f"Linux pipe {cmd} {value} got {got} expected {rc}")
    sem.frame_check(ns, nr, (TAG | fd, TAG | cmd, arg, MASK), page, expected, ctx, rc)


def exercise(ns, slot, *, linux=None):
    query(ns, 1, SET_SIZE, PAGE, slot=slot, linux=linux)
    for fd in (0, 1):
        for value in (0, 1, 37, PAGE - 1, PAGE, (1 << 31) + 1, (1 << 32) - 1):
            query(ns, fd, SET_SIZE, value, slot=slot, linux=linux)
            query(ns, fd, GET_SIZE, value, slot=slot, linux=linux)
        query(ns, fd, FIONREAD, 0, slot=slot, linux=linux)
    for amount in (1, 3, 117, 255, 256, 4073, 4096):
        pair.io(ns, 1, amount, ptr=BASE, slot=slot, linux=linux)
        for fd in (0, 1):
            query(ns, fd, FIONREAD, BASE + 11, slot=slot, linux=linux)
        pair.io(ns, 0, amount // 2, slot=slot, linux=linux)
        for fd in (0, 1):
            query(ns, fd, FIONREAD, BASE + PAGE - 4, slot=slot, linux=linux)
        pair.io(ns, 0, amount, ptr=BASE, slot=slot, linux=linux)
        query(ns, 0, FIONREAD, BASE + 1, slot=slot, linux=linux)


def host_checks(path):
    ns = create.sx.namespace(path)
    for slot in (0, 1):
        pair.allocate(ns, slot=slot)
        exercise(ns, slot)
        for larger in (PAGE + 1, 8192, 1 << 30, 1 << 31):
            query(ns, 1, SET_SIZE, larger, slot=slot)
        pair.io(ns, 1, 2751, slot=slot)
        for offset in range(PAGE + 1):
            query(ns, offset & 1, FIONREAD, BASE + offset, slot=slot)
    return {"frames": ns.calls}


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for slot in (0, 1):
        fds = pair.allocate(ns, slot=slot, linux=libc)
        try:
            exercise(ns, slot, linux=(libc, fds))
        finally:
            os.close(fds[1])
            os.close(fds[0])
    print(json.dumps(ns.calls))


def workload():
    code, page = pair.ep.setup()
    struct.pack_into("<ii", page, 101, 0, 1)
    for offset, value in ((111, 0), (121, 5), (131, 5), (141, 2), (151, 0)):
        struct.pack_into("<I", page, offset, value)
    page[181:184], page[191:193] = b"alp", b"ha"
    calls = [
        (87, (BASE,), 0), (pair.PIPE2, (BASE + 101, NONBLOCK), 0),
        (FCNTL, (1, GET_SIZE, 0), PAGE), (FCNTL, (0, SET_SIZE, 3), PAGE),
        (FCNTL, (1, SET_SIZE, 8192), -95), (FCNTL, (0, SET_SIZE, 0xffffffff), -22),
        (IOCTL, (0, FIONREAD, BASE + 111), 0), (pair.WRITE, (1, BASE, 5), 5),
        (IOCTL | TAG, (TAG, FIONREAD | TAG, BASE + 121), 0), (32, (1,), 2),
        (IOCTL, (2, FIONREAD, BASE + 131), 0), (IOCTL, (1, FIONREAD, 0), -14),
        (pair.READ, (0, BASE + 181, 3), 3), (IOCTL, (1, FIONREAD, BASE + 141), 0),
        (FCNTL, (2, GET_SIZE, 0), PAGE), (436, (1, 2, 0), 0),
        (pair.READ, (0, BASE + 191, 2), 2), (IOCTL, (0, FIONREAD, BASE + 151), 0),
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
    (output / "pipe_control-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

