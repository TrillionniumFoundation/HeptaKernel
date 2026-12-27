#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare access checks on dot components and root handles with Linux."""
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
import test_disk_init_root_components as parent
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_root_access import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
DIRECTORY = os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


ACCESS, FACCESSAT, FACCESSAT2 = 21, 269, 439
EMPTY, NOFOLLOW, EACCESS = 4096, 256, 512


def arguments(nr, fd, ptr, mode, flags):
    if nr == ACCESS:
        return ptr, TAG | mode, MASK, MASK
    return TAG | fd, ptr, TAG | mode, TAG | flags


def verify(ns, target, nr, name, mode, flags=0, *, fd=CWD, rc=0):
    page = bytearray(frames.PAGE)
    if name is None:
        ptr = 0
    else:
        start = 4095 - len(name)
        page[start:] = name + b"\0"
        ptr = BASE + start
    if target:
        libc, actual = target
        value = C.create_string_buffer(name) if name is not None else None
        address = C.addressof(value) if value is not None else 0
        args = arguments(nr, actual if fd == 0 else fd, address, mode, flags)
        got = sem.syscall(libc, nr, *args)
        require(got == rc, f"Linux access {nr} {name} {mode} {flags} got {got} expected {rc}")
    args = arguments(nr, fd, ptr, mode, flags)
    sem.frame_check(ns, nr, args, page, page, bytearray(ns.ctx), rc)


def exercise(ns, libc=None):
    for slot in (0, 1):
        sy.setup(ns, (slot,))
        if slot:
            target = root.open_root(ns, slot, OPEN, b".", DIRECTORY, 0, libc=libc)
        else:
            target = paths.open_path(ns, OPENAT, b".", PATH, 0, slot=slot, libc=libc)
        try:
            for name, mode in itertools.product((b".", b"..", b"./", b".././", b".//.."), range(8)):
                verify(ns, target, ACCESS, name, mode)
                for fd in (CWD, 0):
                    verify(ns, target, FACCESSAT, name, mode, fd=fd)
                    for flags in (0, NOFOLLOW, EACCESS, EMPTY, EMPTY | NOFOLLOW | EACCESS):
                        verify(ns, target, FACCESSAT2, name, mode, flags, fd=fd)
            for mode in range(8):
                verify(ns, target, FACCESSAT, b"", mode, fd=0, rc=-2)
                verify(ns, target, FACCESSAT2, b"", mode, fd=0, rc=-2)
                verify(ns, target, FACCESSAT2, b"", mode, EMPTY, fd=0)
                verify(ns, target, FACCESSAT2, None, mode, EMPTY, fd=0, rc=-14)
                verify(ns, target, FACCESSAT2, b".", mode, 1, fd=0, rc=-22)
                verify(ns, target, FACCESSAT2, b"", mode, EMPTY | 1, fd=0, rc=-22)
            for nr in (ACCESS, FACCESSAT, FACCESSAT2):
                for mode in (8, 0x10000, LOW):
                    verify(ns, target, nr, b".", mode, fd=0, rc=-22)
                verify(ns, target, nr, b"/./..", 0, fd=LOW)
        finally:
            if target:
                os.close(target[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for nr, mode in itertools.product((ACCESS, FACCESSAT, FACCESSAT2), range(8)):
        verify(ns, None, nr, b"/.//../", mode, fd=LOW)
        verify(ns, None, nr, b"./" * 2047 + b".", mode)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    previous = os.getcwd()
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        os.chmod(tmp, 0o755)
        os.mkdir(os.path.join(tmp, "current"), 0o755)
        os.chmod(os.path.join(tmp, "current"), 0o755)
        os.chdir(os.path.join(tmp, "current"))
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
    a, b, c, d = BASE + 95, BASE + 105, BASE + 115, BASE + 125
    calls = [
        (ACCESS | TAG, (a, TAG | 7), 0), (ACCESS, (b, 8), -22),
        (FACCESSAT, (CWD, d, 4), 0), (FACCESSAT2, (LOW, c, 7, EACCESS), 0),
        (87, (BASE,), 0), (428, (CWD, a, 0), 0),
        (FACCESSAT, (0, b, 7), 0), (FACCESSAT2, (0, d, 7, 1), -22),
        (FACCESSAT2, (0, d, 7, EMPTY | NOFOLLOW), 0),
        (FACCESSAT2, (0, a + 1, 7, EMPTY), 0),
        (FACCESSAT2, (0, a + 1, 7, 0), -2),
        (FACCESSAT2, (0, 0, 7, EMPTY), -14),
        (32, (0,), 1), (3, (0,), 0),
        (FACCESSAT2, (1, a + 1, 7, EMPTY | EACCESS), 0),
        (FACCESSAT, (1, d, 1), 0), (3, (1,), 0),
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
    (output / "root-access-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

