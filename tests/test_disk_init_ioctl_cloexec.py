#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check close-on-exec ioctls on aliases and independent descriptors."""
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
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_poll as ep
import test_disk_init_anon_links as parent
import test_disk_init_event_counter as event
import test_disk_init_pipe_pair as pipe
import test_disk_init_socket_pair as sock
import test_disk_init_metadata_route as route
import test_disk_init_root_chdir as root
from test_disk_init_credential_guest import check
from build_disk_init_ioctl_cloexec import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
IOCTL, CLEAR, SET = 16, 0x5450, 0x5451
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset(), metadata_only=frozenset()):
    lib = C.CDLL(str(library))
    total = claimed = 0
    commands = (*range(1040), 21531, 21536, 21537, 21538, CLEAR, SET, LOW)
    selector = lib.metadata_route
    selector.argtypes = [C.c_uint64, C.c_uint64]
    selector.restype = C.c_uint8
    direct_calls = DIRECT | extra
    metadata = direct_calls | METADATA | set(route.DIRECT) | metadata_only
    controls = OPTIONS | CONTROLS
    for nr, cmd in itertools.product((*range(512), LOW), commands):
        expected = (nr in metadata or (nr == 72 and cmd in route.FCNTL)
                    or (nr == IOCTL and cmd in (21537, CLEAR, SET))
                    or (nr == 157 and cmd in controls))
        got = selector(nr, cmd)
        require(got == int(expected), f"metadata route {nr} {cmd} gave {got}")
        total += 1
        claimed += got
    report = dict(cases=total, claimed=claimed)
    for name, direct, options in (("process", direct_calls, OPTIONS), ("accounting", LOCAL, COMMANDS)):
        selector = getattr(lib, name + "_route")
        selector.argtypes = [C.c_uint64, C.c_uint64]
        selector.restype = C.c_uint8
        for nr, cmd in itertools.product((*range(512), LOW), (*range(128), LOW)):
            expected = nr in direct or (nr == 157 and cmd in options)
            require(selector(nr, cmd) == int(expected), f"{name} route {nr} {cmd}")
        report[name + "_cases"] = 513 * 129
    count = 0
    for nr, cmd in itertools.product((*range(512), LOW), range(CLEAR - 2, SET + 3)):
        expected = nr in direct_calls or (nr == IOCTL and cmd in (CLEAR, SET))
        require(lib.process_route(nr, cmd) == int(expected), f"process route {nr} {cmd}")
        count += 1
    report["ioctl_cases"] = count
    selector = lib.directory_route
    selector.argtypes = [C.c_uint64]
    selector.restype = C.c_uint8
    supported = root.DIRECTORY_CALLS | {89, 267} | extra
    for nr in (*range(512), MASK):
        require(selector(nr) == int(nr in supported), f"directory route {nr}")
    report["directory_cases"] = 513
    return report


def control(ns, fd, command, *, arg=MASK, rc=0, linux=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    if not rc:
        struct.pack_into("<Q", ctx, create.GRAPH + 264 + 16 * fd, int(command == SET))
    if linux:
        libc, descriptors = linux
        real = descriptors[fd] if not rc else LOW
        got = sem.syscall(libc, IOCTL, TAG | real, TAG | command, arg)
        require(got == rc, f"Linux ioctl {fd} {command} got {got} expected {rc}")
        for i, desc in enumerate(descriptors):
            flags, = struct.unpack_from("<Q", ctx, create.GRAPH + 264 + 16 * i)
            require(sem.syscall(libc, 72, desc, 1, 0) == flags, f"Linux FD_CLOEXEC {i}")
    sem.frame_check(ns, IOCTL, (TAG | fd, TAG | command, arg, MASK), page, page, ctx, rc)


def exercise(ns, libc=None):
    for slot, flags in itertools.product((0, 1), (0, event.CLOEXEC, event.NONBLOCK | event.CLOEXEC)):
        original = event.allocate(ns, event.EVENT2, 7, flags, slot, linux=libc)
        graph = create.GRAPH
        fds = [original]
        try:
            for fd in range(1, 8):
                struct.pack_into("<4Q", ns.ctx, graph + 32 * fd, 1, 1, 3, 0)
                struct.pack_into("<2Q", ns.ctx, graph + 256 + 16 * fd, 1, int(fd % 2))
                if libc:
                    duplicate = os.dup(original)
                    fds.append(duplicate)
                    os.set_inheritable(duplicate, not fd % 2)
            struct.pack_into("<Q", ns.ctx, graph + 424, 8)
            io = (libc, fds) if libc else None
            for fd, command, value in itertools.product(range(8), (CLEAR, SET), (MASK, 0, BASE)):
                control(ns, fd, command, arg=value, linux=io)
            for fd, command in itertools.product((8, LOW), (SET, CLEAR)):
                control(ns, fd, command, rc=-9, linux=io)
        finally:
            if libc:
                for fd in fds:
                    os.close(fd)
    for pair in (pipe, sock):
        real = pair.allocate(ns, linux=libc)
        io = (libc, real) if libc else None
        try:
            for fd, command in itertools.product((0, 1), (SET, CLEAR)):
                control(ns, fd, command, linux=io)
        finally:
            if libc:
                for fd in real:
                    os.close(fd)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    event.allocate(ns, event.EVENT2, 0, 0)
    control(ns, 1, SET, rc=-9)
    ns.ctx[create.GRAPH + 264] = 2
    for cmd in (SET, CLEAR):
        control(ns, 0, cmd, rc=-5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    calls = [
        (IOCTL, (0, SET, 0), -9), (2, (BASE, 0, 0), 0),
        (IOCTL, (0, SET, MASK), 0), (72, (0, 1), 1),
        (32, (0,), 1), (72, (1, 1), 0),
        (IOCTL | TAG, (TAG | 1, TAG | SET, 0), 0), (72, (1, 1), 1),
        (IOCTL, (0, CLEAR, MASK), 0), (72, (0, 1), 0), (72, (1, 1), 1),
        (3, (1,), 0), (IOCTL, (1, CLEAR, 0), -9), (3, (0,), 0),
        (87, (BASE,), 0), (event.EVENT2, (7, event.CLOEXEC | event.NONBLOCK), 0),
        (IOCTL, (0, CLEAR, 0), 0), (72, (0, 1), 0), (72, (0, 3), event.NONBLOCK | 2),
        (IOCTL, (0, SET, BASE), 0), (72, (0, 1), 1), (3, (0,), 0),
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
    (output / "ioctl_cloexec-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

