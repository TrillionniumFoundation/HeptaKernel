#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare non-cloning open_tree descriptors with Linux."""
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
import test_disk_init_link_mutations as parent
import test_disk_init_ioctl_cloexec as controls
import test_disk_init_symlink as sy
import test_disk_init_memfd as memfd
import test_disk_init_event_counter as event
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_open_tree import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
TREE, CWD, PATH = 428, create.CWD, os.O_PATH
CLOEXEC, NOFOLLOW, EMPTY, NO_AUTOMOUNT = os.O_CLOEXEC, 256, 4096, 2048
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, TREE}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset(), metadata_only=frozenset()):
    return controls.selector_checks(library, extra=extra | {sy.SYMLINK, sy.SYMLINKAT},
                                    metadata_only=metadata_only | {TREE})


def open_tree(ns, name, flags, rc, *, slot=0, fd=CWD, ptr=BASE + 17, libc=None, actual=None,
              number=TREE, attr=0, size=0):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    if name is None:
        ptr = 0
    else:
        index = ptr - BASE
        page[index:index + len(name) + 1] = name + b"\0"
        require(len(page) == 4096, "path test exceeded page")
    args = ((TAG | fd, ptr, TAG | flags, MASK) if number == TREE else
            (TAG | fd, ptr, TAG | flags, attr, size))
    if attr:
        require(attr == BASE + 256, "attribute address")
        page[256:288] = bytes(32)
    if rc >= 0:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32 * rc, 1, rc + 1, 1, 0)
        struct.pack_into("<2Q", ctx, graph + 256 + 16 * rc, 1, int(bool(flags & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384 + 48 * rc, 1, slot + 1, 0, 1, 0, 1)
        start = event.data_at(slot + 1) - 16
        generation, = struct.unpack_from("<Q", ctx, start)
        struct.pack_into("<2Q4096x", ctx, start, generation + 1, 0)
        struct.pack_into("<Q", ctx, start + 16, PATH)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, root.ROOT_TAG)
        struct.pack_into("<Q", ctx, event.STATUS + 8 * rc, 0)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    sem.frame_check(ns, number, args, page, page, ctx, rc)
    if libc:
        path = name if name != b"/" else os.getcwdb()
        value = C.create_string_buffer(path) if name is not None else None
        address = C.addressof(value) if value is not None else 0
        selected = actual if actual is not None else fd
        attributes = C.create_string_buffer(4096) if attr else None
        extra = () if number == TREE else (C.addressof(attributes) if attr else 0, size)
        got = sem.syscall(libc, number, TAG | selected, address, TAG | flags, *extra)
        require(got >= 0 if rc >= 0 else got == rc,
                f"Linux tree syscall {number} fd {fd} {name} {flags} got {got} expected {rc}")
        if got >= 0:
            return libc, got
    return None


def flags_at(ns, fd, flags, target=None):
    page = bytearray(frames.PAGE)
    for cmd, rc in ((1, int(bool(flags & CLOEXEC))), (3, PATH)):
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


def operation(ns, nr, fd, arg, count, rc, target=None):
    page = bytearray(frames.PAGE)
    if target:
        libc, actual = target
        buf = C.create_string_buffer(bytes(page), len(page))
        value = C.addressof(buf) if arg == BASE else arg
        got = sem.syscall(libc, nr, TAG | actual, value, count, 0)
        require(got == rc and buf.raw == page, f"Linux O_PATH {nr} got {got} expected {rc}")
        if nr == 81:
            require(os.stat(".").st_ino == os.fstat(actual).st_ino, "Linux current directory")
    sem.frame_check(ns, nr, (TAG | fd, arg, count, 0), page, page, bytearray(ns.ctx), rc)


def exercise(ns, libc=None):
    cases = [(b".", CWD, 0), (b"/", LOW, 0), (b"", CWD, EMPTY)]
    for slot, (name, fd, required), bits in itertools.product((0, 1), cases, range(8)):
        sy.setup(ns, (slot,))
        flags = (required | (CLOEXEC if bits & 1 else 0) | (NOFOLLOW if bits & 2 else 0)
                 | (NO_AUTOMOUNT if bits & 4 else 0))
        target = open_tree(ns, name, flags, 0, slot=slot, fd=fd, libc=libc)
        try:
            flags_at(ns, 0, flags, target)
            root.inspect(ns, 0, BASE + 19, target)
            operation(ns, 81, 0, 0, 0, 0, target)
            for nr, arg, count in ((0, BASE, 4), (1, BASE, 4), (8, 0, 0),
                                    (72, 4, 0), (16, controls.CLEAR, 0),
                                    (78, BASE, 256), (217, BASE, 256), (74, 0, 0),
                                    (77, 0, 0), (91, 0o755, 0)):
                operation(ns, nr, 0, arg, count, -9, target)
            flags_at(ns, 0, flags, target)
        finally:
            if target:
                os.close(target[1])
    for path, fd, flags, rc in ((None, CWD, 0, -14), (None, CWD, EMPTY, -14),
                                (b"", CWD, 0, -2), (b"", LOW, EMPTY, -9),
                                (b".", LOW, 0, -9), (b".", CWD, 512, -22),
                                (b".", CWD, 32768, -22), (None, CWD, 512, -22)):
        sy.setup(ns, (0,))
        open_tree(ns, path, flags, rc, fd=fd, libc=libc)
    for name, flags in ((b".", 0), (b"", EMPTY)):
        sy.setup(ns, (0, 1))
        first = open_tree(ns, b".", CLOEXEC, 0, libc=libc)
        second = None
        try:
            second = open_tree(ns, name, flags, 1, fd=0, slot=1, libc=libc,
                               actual=first[1] if first else None)
            root.inspect(ns, 1, BASE + 3952, second)
            flags_at(ns, 1, flags, second)
            flags_at(ns, 0, CLOEXEC, first)
        finally:
            for item in (second, first):
                if item:
                    os.close(item[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    sy.setup(ns, ())
    open_tree(ns, b".", 0, -28)
    sy.setup(ns, (0,))
    open_tree(ns, b".", 1, -95)
    open_tree(ns, b"beta", 0, -95)
    open_tree(ns, b".", NOFOLLOW, 0, ptr=BASE + 4094)
    for nr in (17, 18, 19, 20, 40, 73, 75, 93, 187, 190, 193, 196, 199, 221,
               275, 276, 277, 278, 285, 295, 296, 306, 326, 327, 328):
        operation(ns, nr, 0, 0, 0, -9)
    root.inspect(ns, 0, BASE + 3953)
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
    calls = [
        (TREE, (CWD, BASE + 57, 0), -28), (87, (BASE,), 0),
        (TREE | TAG, (TAG | LOW, BASE + 59, TAG | CLOEXEC), 0),
        (72, (0, 1), 1), (72, (0, 3), PATH), (5, (0, BASE + 303), 0),
        (217, (0, BASE + 501, 128), -9), (8, (0, 0, 0), -9),
        (81, (0,), 0), (32, (0,), 1), (3, (0,), 0),
        (72, (1, 1), 0), (72, (1, 3), PATH), (0, (1, BASE, 8), -9),
        (16, (1, controls.SET, 0), -9), (3, (1,), 0),
        (root.OPEN, (BASE + 57, root.DIRECTORY, 0), 0),
        (8, (0, 1, 0), 1), (3, (0,), 0),
        (TREE, (CWD, BASE + 58, EMPTY), 0), (3, (0,), 0),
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
    (output / "open-tree-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

