#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare relative xattrat lookups through ordinary and O_PATH directories."""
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
import test_disk_init_path_directory as paths
import test_disk_init_root_attributes as parent
import test_disk_init_xattrat as attrs
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_root_xattr import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
DIRECTORY = os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


SET, GET, LIST, REMOVE = 463, 464, 465, 466
NOFOLLOW = 256
NAME, VALUE = b"user.a", b"v\0x\xff"


def compare(ns, target, nr, slot, at, size, rc, *, flags=0, data=VALUE, output=None):
    path = create.lifetime.NAMES[1 - slot]
    if target:
        libc, fd = target
        token = C.create_string_buffer(path)
        name = C.create_string_buffer(NAME)
        initial = bytearray(b"\xa5" * 128)
        if nr == SET:
            initial[13:13 + len(data)] = data
        value = C.create_string_buffer(bytes(initial), len(initial))
        ptr = C.addressof(value) + 13
        if nr in (SET, GET):
            record = C.create_string_buffer(struct.pack("<QII", ptr, size, flags))
            tail = C.addressof(name), C.addressof(record), 16
        elif nr == LIST:
            tail = ptr, size
        else:
            tail = (C.addressof(name),)
        got = sem.syscall(libc, nr, TAG | fd, C.addressof(token), TAG | at, *tail)
        require(got == rc, f"Linux xattrat {nr} {size} got {got} expected {rc}")
        if output is not None:
            initial[13:13 + len(output)] = output
        require(value.raw == initial, "Linux xattrat value or bounds")
    attrs.verify(ns, nr, rc, path=path, fd=0, at=at, name=NAME, source=data, size=size,
                 flags=flags, output=output, inode=2 - slot)


def sequence(ns, target, slot, at, data):
    n = len(data)
    names = NAME + b"\0"
    compare(ns, target, GET, slot, at, 80, -61)
    compare(ns, target, SET, slot, at, n, -61, data=data, flags=2)
    compare(ns, target, SET, slot, at, n, 0, data=data, flags=1)
    compare(ns, target, SET, slot, at, n, -17, data=data, flags=1)
    compare(ns, target, GET, slot, at, 0, n)
    if n > 1:
        compare(ns, target, GET, slot, at, n - 1, -34)
    compare(ns, target, GET, slot, at, 80, n, output=data or None)
    compare(ns, target, LIST, slot, at, 0, len(names))
    compare(ns, target, LIST, slot, at, len(names) - 1, -34)
    compare(ns, target, LIST, slot, at, 80, len(names), output=names)
    compare(ns, target, SET, slot, at, len(VALUE), 0, flags=2)
    compare(ns, target, GET, slot, at, len(VALUE), len(VALUE), output=VALUE)
    compare(ns, target, REMOVE, slot, at, 0, 0)
    compare(ns, target, REMOVE, slot, at, 0, -61)
    compare(ns, target, LIST, slot, at, 80, 0)


def exercise(ns, libc=None):
    if libc:
        os.mkdir("other")
    for slot, kind in itertools.product((0, 1), range(4)):
        sy.setup(ns, (slot,))
        struct.pack_into("<Q", ns.ctx, create.modes.MODES + 8 * (1 - slot), 0o100600)
        start = attrs.attr.ATTR
        ns.ctx[start:start + 4 * attrs.attr.WIDTH] = bytes(4 * attrs.attr.WIDTH)
        if libc:
            regular = create.lifetime.NAMES[1 - slot]
            Path(os.fsdecode(regular)).write_bytes(b"data")
            os.chmod(regular, 0o600)
        if kind == 0:
            target = root.open_root(ns, slot, OPEN, b".", DIRECTORY, 0, libc=libc)
        elif kind == 1:
            target = paths.open_path(ns, OPENAT, b".", PATH, 0, slot=slot, libc=libc)
        else:
            target = tree.open_tree(ns, b".", 0, 0, slot=slot,
                                    number=428 if kind == 2 else 467, libc=libc)
        if target:
            previous = os.getcwd()
            os.chdir("other")
        try:
            for at, n in itertools.product((0, NOFOLLOW), (0, 1, 4, 17, 79, 80)):
                data = bytes((i * 27 + n) & 255 for i in range(n))
                sequence(ns, target, slot, at, data)
        finally:
            if target:
                os.chdir(previous)
                os.close(target[1])
                os.unlink(regular)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    os.umask(0o022)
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
    code.append("movw $46, 0x600039")
    page[57:59] = b".\0"
    path, key, data = BASE + 8, BASE + 95, BASE + 111
    write, read, query = BASE + 141, BASE + 165, BASE + 189
    for pos, value in ((95, int.from_bytes(NAME, "little")), (111, int.from_bytes(VALUE, "little")),
                       (141, data), (149, (1 << 32) | 4), (165, BASE + 301), (173, 4),
                       (189, 0), (197, 0)):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + pos:#x}"])
        struct.pack_into("<Q", page, pos, value)
    page[301:305] = VALUE
    page[391:398] = NAME + b"\0"
    calls = [
        (87, (BASE,), 0), (428, (CWD, BASE + 57, 0), 0),
        (GET, (0, path, 0, key, query, 16), -61),
        (SET | TAG, (TAG, path, TAG | NOFOLLOW, key, write, 16), 0),
        (SET, (0, path, 0, key, write, 16), -17),
        (GET, (0, path, 0, key, query, 16), 4),
        (32, (0,), 1), (3, (0,), 0),
        (GET, (1, path, NOFOLLOW, key, read, 16), 4),
        (LIST, (1, path, 0, BASE + 391, 6), -34),
        (LIST, (1, path, 0, BASE + 391, 7), 7),
        (REMOVE, (1, path, NOFOLLOW, key), 0),
        (GET, (1, path, 0, key, query, 16), -61),
        (LIST, (1, path, 0, BASE + 391, 7), 0),
        (REMOVE, (1, path, 0, key), -61),
        (3, (1,), 0),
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
    (output / "root-xattr-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

