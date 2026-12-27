#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare root O_PATH flag filtering and descriptor lifetime with Linux."""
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
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_poll as ep
import test_disk_init_open_tree_attr as parent
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_memfd as memfd
import test_disk_init_event_counter as event
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_path_directory import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
CLOEXEC, NOFOLLOW, DIRECTORY = os.O_CLOEXEC, os.O_NOFOLLOW, os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


def open_path(ns, nr, name, flags, rc, *, slot=0, fd=CWD, libc=None, actual=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    ptr = BASE + 57
    page[57:59] = name + b"\0"
    args = ((ptr, TAG | flags, 0, MASK) if nr == OPEN else
            (TAG | fd, ptr, TAG | flags, MASK))
    if rc >= 0:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32 * rc, 1, rc + 1, 1, 0)
        struct.pack_into("<2Q", ctx, graph + 256 + 16 * rc, 1, int(bool(flags & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384 + 48 * rc, 1, slot + 1, 0, 1, 0, 1)
        start = event.data_at(slot + 1) - 16
        generation, = struct.unpack_from("<Q", ctx, start)
        struct.pack_into("<2Q4096x", ctx, start, generation + 1, 0)
        struct.pack_into("<Q", ctx, start + 16, flags & (PATH | NOFOLLOW | DIRECTORY))
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, root.ROOT_TAG)
        struct.pack_into("<Q", ctx, event.STATUS + 8 * rc, 0)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    sem.frame_check(ns, nr, args, page, page, ctx, rc)
    if libc:
        text = name if name == b"." else os.getcwdb()
        value = C.create_string_buffer(text)
        address = C.addressof(value)
        selected = actual if actual is not None else fd
        linux = ((address, TAG | flags, 0) if nr == OPEN else
                 (TAG | selected, address, TAG | flags, 0))
        got = sem.syscall(libc, nr, *linux)
        require(got >= 0 if rc >= 0 else got == rc,
                f"Linux O_PATH {nr} {name} {flags} got {got} expected {rc}")
        if got >= 0:
            return libc, got
    return None


def flags_at(ns, fd, flags, target=None):
    page = bytearray(frames.PAGE)
    for cmd, rc in ((1, int(bool(flags & CLOEXEC))), (3, flags & (PATH | NOFOLLOW | DIRECTORY))):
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
    for nr, slot, name, mask in itertools.product((OPEN, OPENAT), (0, 1), (b".", b"/"), range(16)):
        flags = (PATH | (NOFOLLOW if mask & 1 else 0) | (DIRECTORY if mask & 2 else 0)
                 | (CLOEXEC if mask & 4 else 0) | (os.O_NONBLOCK | os.O_RDWR if mask & 8 else 0))
        sy.setup(ns, (slot,))
        target = open_path(ns, nr, name, flags, 0, slot=slot, fd=CWD if name == b"." else LOW,
                           libc=libc)
        try:
            flags_at(ns, 0, flags, target)
            root.inspect(ns, 0, BASE + 73, target)
            tree.operation(ns, 81, 0, 0, 0, 0, target)
            for call, arg, count in ((0, BASE, 1), (8, 0, 0), (72, 4, 0), (217, BASE, 256)):
                tree.operation(ns, call, 0, arg, count, -9, target)
        finally:
            if target:
                os.close(target[1])
    sy.setup(ns, (0, 1))
    open_path(ns, OPENAT, b".", PATH, -9, fd=LOW, libc=libc)
    first = tree.open_tree(ns, b".", CLOEXEC, 0, libc=libc)
    second = None
    try:
        second = open_path(ns, OPENAT, b".", PATH | DIRECTORY, 1, slot=1, fd=0,
                           libc=libc, actual=first[1] if first else None)
        flags_at(ns, 0, PATH | CLOEXEC, first)
        flags_at(ns, 1, PATH | DIRECTORY, second)
    finally:
        for item in (first, second):
            if item:
                os.close(item[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    sy.setup(ns, ())
    open_path(ns, OPEN, b".", PATH, -28)
    sy.setup(ns, (0, 1))
    root.open_root(ns, 0, OPEN, b".", DIRECTORY, 0)
    open_path(ns, OPENAT, b".", PATH, 1, fd=0, slot=1)
    root.seek(ns, 0, 8, 0, 8)
    tree.operation(ns, 8, 1, 0, 1, -9)
    root.seek(ns, 0, 0, 1, 8)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    previous = os.getcwd()
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        os.chmod(tmp, 0o755)
        os.chdir(tmp)
        try:
            exercise(ns, libc)
        finally:
            os.chdir(previous)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    code.extend(["movw $46, 0x600039", "movw $47, 0x60003b"])
    page[57:61] = b".\0/\0"
    page[303:447] = root.record()
    visible = PATH | DIRECTORY | NOFOLLOW
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (OPEN | TAG, (BASE + 57, TAG | visible | CLOEXEC | os.O_NONBLOCK, 0), 0),
        (72, (0, 1), 1), (72, (0, 3), visible), (5, (0, BASE + 303), 0),
        (OPENAT, (0, BASE + 57, PATH | os.O_RDWR, 0), 1),
        (72, (1, 3), PATH), (8, (1, 0, 0), -9), (81, (1,), 0),
        (32, (0,), 2), (3, (0,), 0), (72, (2, 3), visible),
        (217, (2, BASE + 901, 64), -9), (3, (1,), 0), (3, (2,), 0),
        (OPENAT, (LOW, BASE + 59, DIRECTORY, 0), 0), (8, (0, 0, 0), 0), (3, (0,), 0),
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
    (output / "path-directory-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

