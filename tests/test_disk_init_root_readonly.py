#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check read-only root opens and retained O_DIRECTORY status against Linux."""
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
import test_disk_init_root_access as parent
import test_disk_init_root_open as root
import test_disk_init_symlink as sy
from test_disk_init_credential_guest import check
from build_disk_init_root_readonly import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OPEN, OPENAT = 2, 257
DIRECTORY, LARGEFILE, CWD = os.O_DIRECTORY, 32768, create.CWD
CLOEXEC, NONBLOCK = event.CLOEXEC, event.NONBLOCK
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


def open_root(ns, slot, nr, name, flags, rc, *, libc=None, ptr=BASE + 17, fd=CWD, actual=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    index = ptr - BASE
    page[index:index + len(name) + 1] = name + b"\0"
    require(len(page) == 4096, "root name fixture")
    directory = LOW if name.startswith(b"/") else fd
    args = ((TAG | directory, ptr, TAG | flags, MASK) if nr == OPENAT else
            (ptr, TAG | flags, MASK, MASK))
    if rc >= 0:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32 * rc, 1, rc + 1, 1, 0)
        struct.pack_into("<2Q", ctx, graph + 256 + 16 * rc, 1, int(bool(flags & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384 + 48 * rc, 1, slot + 1, 0, 1, 0, 1)
        start = event.data_at(slot + 1) - 16
        generation, = struct.unpack_from("<Q", ctx, start)
        struct.pack_into("<2Q4096x", ctx, start, generation + 1, 0)
        if not flags & DIRECTORY:
            struct.pack_into("<Q", ctx, start + 16, LARGEFILE)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, root.ROOT_TAG)
        struct.pack_into("<Q", ctx, event.STATUS + 8 * rc, flags & NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    sem.frame_check(ns, nr, args, page, page, ctx, rc)
    if libc:
        value = C.create_string_buffer(name)
        if actual is not None:
            directory = actual
        address = C.addressof(value)
        inputs = (TAG | directory, address, TAG | flags) if nr == OPENAT else (address, TAG | flags)
        got = sem.syscall(libc, nr, *inputs, 0)
        require(got >= 0, f"Linux open directory {nr} {flags} got {got}")
        info = os.fstat(got)
        ref = os.stat("/")
        require((info.st_dev, info.st_ino) == (ref.st_dev, ref.st_ino), "Linux root identity")
        return libc, got
    return None


def flags_at(ns, fd, flags, target=None):
    page = bytearray(frames.PAGE)
    for cmd, rc in ((1, int(bool(flags & CLOEXEC))), (3, LARGEFILE | (flags & (DIRECTORY | NONBLOCK)))):
        if target:
            libc, desc = target
            got = sem.syscall(libc, 72, desc, cmd)
            require(got == rc, f"Linux fcntl {cmd} got {got} expected {rc}")
        ctx = bytearray(ns.ctx)
        args = TAG | fd, TAG | cmd, 0, 0
        if cmd == 1:
            frame = frames.registers(TAG | 72, args[:3])
            frame[5] = 0
            saved = [frame[i] for i in create.dirs.task.REGISTERS]
            saved[0] = 72
            struct.pack_into("<16Q", ctx, 65696, *saved)
            ctx[65824:65920] = ctx[65600:65696]
            ctx[65920:70016] = page
            struct.pack_into("<Q", ctx, 70016, rc)
        sem.frame_check(ns, 72, args, page, page, ctx, rc)


def exercise(ns, libc=None):
    names = (b".", b"/", b"..", b"./", b".//..", b"/../.", b".././..")
    for nr, slot, name, extra in itertools.product((OPEN, OPENAT), (0, 1), names, range(8)):
        sy.setup(ns, (slot,))
        flags = (DIRECTORY if extra & 1 else 0) | (CLOEXEC if extra & 2 else 0)
        if extra & 4:
            flags |= NONBLOCK | LARGEFILE
        target = open_root(ns, slot, nr, name, flags, 0, libc=libc, ptr=BASE + 4095 - len(name))
        try:
            flags_at(ns, 0, flags, target)
            root.inspect(ns, 0, BASE + 73)
            root.seek(ns, 0, 0, 1, 0, target)
        finally:
            if target:
                os.close(target[1])
    sy.setup(ns, (0, 1))
    first = open_root(ns, 0, OPEN, b".", 0, 0, libc=libc)
    second = None
    try:
        second = open_root(ns, 1, OPENAT, b"../.", DIRECTORY, 1, fd=0, libc=libc,
                           actual=first[1] if first else None)
        flags_at(ns, 0, 0, first)
        flags_at(ns, 1, DIRECTORY, second)
    finally:
        for item in (second, first):
            if item:
                os.close(item[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    sy.setup(ns, ())
    open_root(ns, 0, OPEN, b"..", 0, -28)
    sy.setup(ns, (1,))
    open_root(ns, 1, OPENAT, b"./" * 2047 + b".", 0, 0, ptr=BASE)
    flags_at(ns, 0, 0)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    previous = os.getcwd()
    os.chdir("/")
    try:
        exercise(ns, libc)
    finally:
        os.chdir(previous)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for pos, name in ((95, b"."), (105, b".."), (115, b"/../."), (125, b".//..")):
        value = int.from_bytes(name, "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + pos:#x}"])
        struct.pack_into("<Q", page, pos, value)
    page[201:345] = root.record()
    page[391:535] = root.record()
    a, b, c, d = BASE + 95, BASE + 105, BASE + 115, BASE + 125
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (OPEN | TAG, (d, TAG | NONBLOCK | CLOEXEC, 0), 0),
        (72, (0, 1), 1), (72, (0, 3), LARGEFILE | NONBLOCK),
        (5, (0, BASE + 201), 0), (0, (0, BASE, 1), -21),
        (OPENAT, (0, b, DIRECTORY, 0), 1),
        (72, (1, 3), LARGEFILE | DIRECTORY), (5, (1, BASE + 391), 0),
        (32, (0,), 2), (3, (0,), 0), (72, (2, 3), LARGEFILE | NONBLOCK),
        (3, (1,), 0), (3, (2,), 0),
        (OPENAT, (LOW, c, 0, 0), 0),
        (OPENAT, (0, a, 0, 0), 1), (72, (1, 3), LARGEFILE),
        (3, (1,), 0), (3, (0,), 0),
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
    (output / "root_open-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

