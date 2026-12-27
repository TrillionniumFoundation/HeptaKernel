#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare lookup through ordinary and O_PATH RAM root descriptors with Linux."""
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
import test_disk_init_link_follow as links
import test_disk_init_root_stat_at as parent
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_root_lookup import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
DIRECTORY = os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


OPENAT2, FSTATAT, STATX = 437, 262, 332
FACCESSAT, FACCESSAT2 = 269, 439
LOOKUPS = OPENAT, OPENAT2, FSTATAT, STATX, FACCESSAT, FACCESSAT2
MODES, SIZES = (0o100444, 0o100777), (211, 73)


def arguments(nr, dirfd, name, dst, how):
    return {
        OPENAT: (dirfd, name, 0, 0),
        OPENAT2: (dirfd, name, how, 24),
        FSTATAT: (dirfd, name, dst, 0),
        STATX: (dirfd, name, 0, 0x7ff, dst),
        FACCESSAT: (dirfd, name, 4, 0),
        FACCESSAT2: (dirfd, name, 4, 0),
    }[nr]


def linux_check(target, nr, name, slot, rc):
    libc, descriptor = target
    label = C.create_string_buffer(name)
    how = C.create_string_buffer(24)
    guard = bytes([0xa5]) * 282
    data = C.create_string_buffer(guard, len(guard))
    args = arguments(nr, TAG | descriptor, C.addressof(label), C.addressof(data) + 13,
                     C.addressof(how))
    current = os.getcwd()
    os.chdir("other")
    try:
        got = sem.syscall(libc, nr, *args)
    finally:
        os.chdir(current)
    info = os.stat(name, dir_fd=descriptor) if rc >= 0 else None
    if nr in (OPENAT, OPENAT2) and got >= 0:
        try:
            require(info and os.fstat(got).st_ino == info.st_ino, "Linux relative open identity")
        finally:
            os.close(got)
        got = 1
    require(got == rc, f"Linux relative {nr} {name} got {got} expected {rc}")
    if not info or nr not in (FSTATAT, STATX):
        require(data.raw == guard, "Linux unexpected output")
        return
    width = 144 if nr == FSTATAT else 256
    payload = data.raw[13:13 + width]
    require(data.raw[:13] == guard[:13] and data.raw[13 + width:] == guard[13 + width:],
            "Linux record overrun")
    if nr == FSTATAT:
        inode, = struct.unpack_from("<Q", payload, 8)
        mode, = struct.unpack_from("<I", payload, 24)
        size, = struct.unpack_from("<Q", payload, 48)
    else:
        mode, = struct.unpack_from("<H", payload, 28)
        inode, size = struct.unpack_from("<QQ", payload, 32)
    require((inode, mode, size) == (info.st_ino, MODES[slot], SIZES[slot]),
            "Linux relative metadata")


def compare(ns, target, nr, name, slot, pos, missing):
    opening = nr in (OPENAT, OPENAT2)
    rc = -2 if missing else int(opening)
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    page[pos:pos + len(name) + 1] = name + b"\0"
    page[201:225] = bytes(24)
    expected = page.copy()
    dst = 381
    args = arguments(nr, TAG, BASE + pos, BASE + dst, BASE + 201)
    if nr in (FSTATAT, STATX) and not missing:
        data = links.record(nr, 2 - slot, MODES[slot], SIZES[slot])
        expected[dst:dst + len(data)] = data
    if nr in (OPENAT, FSTATAT, STATX) or (nr == OPENAT2 and not missing):
        frame = frames.registers(TAG | nr, args[:3])
        frame[5] = args[3]
        if nr == STATX:
            frame[7] = args[4]
        saved = [frame[i] for i in create.dirs.task.REGISTERS]
        saved[3] = CWD
        if opening:
            saved[0] = OPENAT
            saved[5] = 0
            saved[8] = 0
        struct.pack_into("<16Q", ctx, 65696, *saved)
        ctx[65824:65920] = ctx[65600:65696]
    if nr == OPENAT:
        ctx[65920:70016] = page
    if opening and not missing:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32, 1, 2, 1, 0)
        struct.pack_into("<2Q", ctx, graph + 272, 1, 0)
        struct.pack_into("<6Q", ctx, graph + 432, 1, 2 - slot, 0, 1, 0, 1)
    if target:
        linux_check(target, nr, name, slot, rc)
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)


def exercise(ns, libc=None):
    if libc:
        os.mkdir("other")
    for slot in (0, 1):
        regular = create.lifetime.NAMES[1 - slot]
        if libc:
            Path(os.fsdecode(regular)).write_bytes(bytes(SIZES[slot]))
            os.chmod(regular, MODES[slot] & 0o777)
        try:
            for kind, nr, missing, edge in itertools.product(range(4), LOOKUPS,
                                                             (False, True), (False, True)):
                sy.setup(ns, (slot,))
                if kind == 0:
                    target = root.open_root(ns, slot, OPEN, b".", DIRECTORY, 0, libc=libc)
                elif kind == 1:
                    target = paths.open_path(ns, OPENAT, b".", PATH, 0, slot=slot, libc=libc)
                else:
                    target = tree.open_tree(ns, b".", 0, 0, slot=slot,
                                            number=428 if kind == 2 else 467, libc=libc)
                try:
                    name = b"gone" if missing else regular
                    pos = 4095 - len(name) if edge else 13
                    compare(ns, target, nr, name, slot, pos, missing)
                finally:
                    if target:
                        os.close(target[1])
        finally:
            if libc:
                os.unlink(regular)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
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
    code.append("movw $46, 0x600039")
    page[57:59] = b".\0"
    for i in (151, 159, 167):
        code.append(f"movq $0, {BASE + i:#x}")
        page[i:i + 8] = bytes(8)
    page[201:345] = links.record(FSTATAT, 2, 0o100600, 13)
    page[391:647] = links.record(STATX, 2, 0o100600, 13)
    page[701:845] = parent.record(FSTATAT)
    calls = [
        (87, (BASE,), 0), (76, (BASE + 8, 13), 0),
        (428, (CWD, BASE + 57, 0), 0),
        (FSTATAT | TAG, (TAG, BASE + 8, BASE + 201, 0), 0),
        (FACCESSAT, (0, BASE + 8, 4), 0), (FACCESSAT2, (0, BASE, 4, 0), -2),
        (OPENAT, (TAG, BASE + 8, 0, 0), 1),
        (OPENAT2, (1, BASE + 8, BASE + 151, 24), -20),
        (32, (0,), 2), (3, (0,), 0),
        (STATX, (2, BASE + 8, 0, 0x7ff, BASE + 391), 0),
        (OPENAT2, (2, BASE, BASE + 151, 24), -2),
        (OPENAT2, (2, BASE + 8, BASE + 151, 24), 0),
        (FACCESSAT2, (2, BASE + 8, 4, 0), 0),
        (FSTATAT, (2, BASE + 58, BASE + 701, 4096), 0),
        (3, (2,), 0), (3, (1,), 0), (3, (0,), 0),
        (OPENAT, (CWD, BASE + 57, DIRECTORY, 0), 0),
        (OPENAT, (0, BASE + 8, 0, 0), 1),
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
    (output / "root-lookup-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

