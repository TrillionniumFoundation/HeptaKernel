#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare metadata for root dot components with Linux."""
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
import test_disk_init_root_xattr as parent
import test_disk_init_root_stat_at as root_at
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_root_components import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
DIRECTORY = os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


STAT, LSTAT, FSTATAT, STATX = 4, 6, 262, 332
OPS = STAT, LSTAT, FSTATAT, STATX
NAMES = (b".", b"..", b"./", b"../", b"////.", b"/..", b"/./../", b"././/..",
         b"..///./..", b"/./././/..//", b".//../././../../")


def arguments(nr, fd, name, dst, flags):
    if nr in (STAT, LSTAT):
        return name, dst, MASK, MASK
    return root_at.arguments(nr, fd, name, dst, flags, 0x7ff)


def linux_check(libc, nr, fd, name, flags, rc):
    token = C.create_string_buffer(name)
    width = 256 if nr == STATX else 144
    guard = b"\xa5" * (width + 26)
    data = C.create_string_buffer(guard, len(guard))
    dst = 0 if rc == -14 else C.addressof(data) + 13
    got = sem.syscall(libc, nr, *arguments(nr, fd, C.addressof(token), dst, flags))
    require(got == rc, f"Linux root components {nr} {name} got {got} expected {rc}")
    if rc:
        require(data.raw == guard, "Linux wrote on rejection")
        return
    require(data.raw[:13] == data.raw[-13:] == guard[:13], "Linux record bounds")
    payload = data.raw[13:-13]
    expected = os.stat("/")
    if nr == STATX:
        mask, block = struct.unpack_from("<II", payload)
        require(mask & 0x7ff == 0x7ff, "Linux statx basic mask")
        links, = struct.unpack_from("<I", payload, 16)
        mode, = struct.unpack_from("<H", payload, 28)
        ino, size = struct.unpack_from("<QQ", payload, 32)
        dev = os.makedev(*struct.unpack_from("<II", payload, 136))
    else:
        dev, ino, links, mode = struct.unpack_from("<QQQI", payload)
        size, block = struct.unpack_from("<qq", payload, 48)
    require((dev, ino, links, mode, size, block) ==
            (expected.st_dev, expected.st_ino, expected.st_nlink, expected.st_mode,
             expected.st_size, expected.st_blksize), "Linux root metadata")


def verify(ns, nr, name, pos, dst, *, fd=CWD, target=None, flags=0, rc=0):
    page = bytearray(frames.PAGE)
    page[pos:pos + len(name) + 1] = name + b"\0"
    require(len(page) == 4096, "component fixture")
    expected = page.copy()
    if not rc:
        data = root_at.record(STATX if nr == STATX else FSTATAT)
        expected[dst - BASE:dst - BASE + len(data)] = data
    if target:
        libc, actual = target
        linux_check(libc, nr, actual if fd == 0 else fd, name, flags, rc)
    args = arguments(nr, fd, BASE + pos, dst, flags)
    sem.frame_check(ns, nr, args, page, expected, bytearray(ns.ctx), rc)


def exercise(ns, libc=None):
    for slot in (0, 1):
        sy.setup(ns, (slot,))
        if slot:
            target = root.open_root(ns, slot, OPEN, b".", DIRECTORY, 0, libc=libc)
        else:
            target = tree.open_tree(ns, b".", 0, 0, slot=slot, libc=libc)
        try:
            for nr, name in itertools.product(OPS, NAMES):
                end = 4095 - len(name)
                verify(ns, nr, name, end, BASE + 71, target=target)
                verify(ns, nr, name, 19, BASE + 19, target=target)
                verify(ns, nr, name, 19, 0, target=target, rc=-14)
                if nr in (FSTATAT, STATX):
                    for flags in (0, 256, 2048, 4096, 4352):
                        verify(ns, nr, name, end, BASE + 315, target=target, flags=flags, fd=0)
                    verify(ns, nr, name, end, BASE + 315, target=target, flags=1, fd=0, rc=-22)
                    if name.startswith(b"/"):
                        verify(ns, nr, name, end, BASE + 71, fd=LOW, target=target)
        finally:
            if target:
                os.close(target[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for nr in OPS:
        last = 4096 - (256 if nr == STATX else 144)
        verify(ns, nr, b".././", 0, BASE + last)
        for bad in (BASE - 1, BASE + last + 1, MASK):
            verify(ns, nr, b".", 11, bad, rc=-14)
        verify(ns, nr, b"./" * 2047 + b".", 0, BASE)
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
    for pos in (201, 391, 601, 1201):
        page[pos:pos + 144] = root.record()
    for pos in (831, 3840):
        page[pos:pos + 256] = root_at.record(STATX)
    a, b, c, d = BASE + 95, BASE + 105, BASE + 115, BASE + 125
    calls = [
        (STAT | TAG, (a, BASE + 201), 0), (LSTAT, (b, BASE + 391), 0),
        (FSTATAT, (CWD, d, BASE + 601, 0), 0),
        (STATX, (LOW, c, 256, 0x7ff, BASE + 831), 0),
        (87, (BASE,), 0), (428, (CWD, a, 0), 0),
        (FSTATAT, (0, b, BASE + 1201, 4096), 0),
        (STATX, (0, d, 1, 0x7ff, BASE), -22),
        (STATX, (0, d, 0, 0x7ff, BASE + 3841), -14),
        (STATX, (0, d, 0, 0x7ff, BASE + 3840), 0),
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
    (output / "root-components-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

