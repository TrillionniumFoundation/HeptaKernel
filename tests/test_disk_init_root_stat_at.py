#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check AT_EMPTY_PATH metadata on both regular and O_PATH root directories."""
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
import test_disk_init_path_directory as parent
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_root_stat_at import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
NOFOLLOW, DIRECTORY = os.O_NOFOLLOW, os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


FSTATAT, STATX = 262, 332
EMPTY, NO_AUTO, NO_FOLLOW = 4096, 2048, 256
FORCE, CACHE, BASIC = 8192, 16384, 0x7ff


def record(nr):
    if nr == FSTATAT:
        return root.record()
    data = bytearray(256)
    struct.pack_into("<II", data, 0, BASIC, 4096)
    struct.pack_into("<I", data, 16, 2)
    struct.pack_into("<H", data, 28, 0o40755)
    struct.pack_into("<QQ", data, 32, root.ROOT_ID, 96)
    struct.pack_into("<I", data, 140, 1)
    return data


def arguments(nr, fd, name, addr, flags, mask):
    if nr == FSTATAT:
        return TAG | fd, name, addr, TAG | flags
    return TAG | fd, name, TAG | flags, TAG | mask, addr


def linux_record(nr, fd, raw):
    ref = os.fstat(fd)
    if nr == FSTATAT:
        dev, inode, links, mode, uid, gid = struct.unpack_from("<QQQIII", raw)
        size, block, blocks = struct.unpack_from("<qqq", raw, 48)
    else:
        mask, block = struct.unpack_from("<II", raw)
        require(mask & BASIC == BASIC, f"Linux statx returned mask {mask:#x}")
        links, uid, gid, mode = struct.unpack_from("<IIIH", raw, 16)
        inode, size, blocks = struct.unpack_from("<QQQ", raw, 32)
        dev = os.makedev(*struct.unpack_from("<II", raw, 136))
    require((dev, inode, links, mode, uid, gid, size, block, blocks) ==
            (ref.st_dev, ref.st_ino, 2, 0o40755, ref.st_uid, ref.st_gid,
             ref.st_size, ref.st_blksize, ref.st_blocks), "Linux descriptor metadata")


def compare(ns, target, nr, name, dst, flags, rc=0, mask=BASIC):
    data = record(nr)
    page = bytearray(frames.PAGE)
    if BASE <= name < BASE + 4096:
        page[name - BASE] = 0
    expected = page.copy()
    if rc == 0:
        expected[dst - BASE:dst - BASE + len(data)] = data
        require(len(expected) == 4096, "bad expected write")
    if target:
        libc, desc = target
        value = C.create_string_buffer(b"")
        ptr = C.addressof(value) if name else 0
        guard = b"\xa5" * (len(data) + 26)
        result = C.create_string_buffer(guard, len(guard))
        addr = C.addressof(result) + 13 if dst else 0
        got = sem.syscall(libc, nr, *arguments(nr, desc, ptr, addr, flags, mask))
        require(got == rc, f"Linux stat {nr} {name} {dst} {flags} {mask} got {got} expected {rc}")
        require(result.raw[:13] == result.raw[-13:] == guard[:13], "Linux stat bounds")
        if rc == 0:
            linux_record(nr, desc, result.raw[13:-13])
        else:
            require(result.raw == guard, "Linux wrote on rejected query")
    args = arguments(nr, 0, name, dst, flags, mask)
    sem.frame_check(ns, nr, args, page, expected, bytearray(ns.ctx), rc)


def exercise(ns, libc=None):
    for slot, kind in itertools.product((0, 1), range(4)):
        sy.setup(ns, (slot,))
        if kind == 0:
            target = root.open_root(ns, slot, OPENAT, b".", DIRECTORY, 0, libc=libc)
        elif kind == 1:
            target = parent.open_path(ns, OPEN, b".", PATH | NOFOLLOW, 0, slot=slot, libc=libc)
        else:
            target = tree.open_tree(ns, b".", 0, 0, slot=slot,
                                    number=428 if kind == 2 else 467, libc=libc)
        try:
            for nr, name in itertools.product((FSTATAT, STATX), (0, BASE, BASE + 4095)):
                modes = (0, NO_AUTO, NO_FOLLOW, NO_AUTO | NO_FOLLOW)
                if nr == STATX:
                    modes += (FORCE, CACHE, FORCE | NO_FOLLOW, CACHE | NO_AUTO)
                for mode, dst in itertools.product(modes, (BASE, BASE + 81, BASE + 4096 - len(record(nr)))):
                    compare(ns, target, nr, name, dst, EMPTY | mode)
                compare(ns, target, nr, name, BASE, 0, -2 if name else -14)
                compare(ns, target, nr, name, 0, EMPTY, -14)
                compare(ns, target, nr, name, BASE, 1, -22)
                compare(ns, target, nr, name, BASE, EMPTY | 1)
                compare(ns, target, nr, name, BASE, EMPTY | 0x80000000)
                compare(ns, target, nr, name, BASE, EMPTY | FORCE | CACHE,
                        -22 if nr == STATX else 0)
                if nr == STATX:
                    compare(ns, target, nr, name, BASE, EMPTY, -22, 1 << 31)
                else:
                    compare(ns, target, nr, name, BASE, EMPTY | FORCE)
        finally:
            if target:
                os.close(target[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    sy.setup(ns, (0,))
    parent.open_path(ns, OPENAT, b".", PATH | DIRECTORY, 0)
    for nr in (FSTATAT, STATX):
        for pos in range(4097 - len(record(nr)), 4097):
            compare(ns, None, nr, BASE + 4095, BASE + pos, EMPTY, -14)
        for bad in (BASE - 1, BASE + 4096, MASK):
            compare(ns, None, nr, bad, BASE, EMPTY, -14)
            compare(ns, None, nr, bad, BASE, EMPTY | 1, -22)
            compare(ns, None, nr, BASE, bad, EMPTY, -14)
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
    code.extend(["movw $46, 0x600039", "movb $0, 0x600fff"])
    page[57:59] = b".\0"
    page[-1] = 0
    for index, nr in ((111, FSTATAT), (303, STATX), (603, STATX), (901, FSTATAT),
                      (1051, FSTATAT), (1211, STATX), (3840, STATX)):
        data = record(nr)
        page[index:index + len(data)] = data
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (OPENAT, (CWD, BASE + 57, DIRECTORY, 0), 0),
        (428, (CWD, BASE + 57, 0), 1),
        (FSTATAT | TAG, arguments(FSTATAT, 0, BASE + 58, BASE + 111, EMPTY, BASIC), 0),
        (STATX, (0, 0, EMPTY, BASIC, BASE + 303), 0),
        (STATX | TAG, arguments(STATX, 1, BASE + 58, BASE + 603, EMPTY | FORCE, BASIC), 0),
        (FSTATAT, (1, 0, BASE + 901, EMPTY | NO_FOLLOW), 0),
        (FSTATAT, (1, BASE + 58, BASE + 901, EMPTY | 1), 0),
        (STATX, (1, 0, EMPTY | CACHE | FORCE, BASIC, BASE), -22),
        (FSTATAT, (1, 0, BASE, 0), -14),
        (STATX, (1, BASE + 58, 0, BASIC, BASE), -2),
        (STATX, (1, 0, EMPTY, 1 << 31, BASE), -22),
        (STATX, (1, BASE + 58, EMPTY, BASIC, BASE + 3841), -14),
        (32, (1,), 2), (3, (1,), 0), (3, (0,), 0),
        (FSTATAT, (2, BASE + 4095, BASE + 1051, EMPTY), 0),
        (STATX, (2, BASE + 58, EMPTY | CACHE, BASIC, BASE + 1211), 0),
        (STATX, (2, BASE + 4095, EMPTY | NO_AUTO, BASIC, BASE + 3840), 0),
        (3, (2,), 0),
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
    (output / "root-stat-at-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

