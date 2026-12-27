#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare relative file creation, ownership and timestamps with raw Linux calls."""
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
import test_disk_init_root_rename as parent
import test_disk_init_mknod as nodes
import test_disk_init_chown as owners
import test_disk_init_utimes as times
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_root_attributes import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
DIRECTORY = os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


MKNODAT, FCHOWNAT, FUTIMESAT, UTIMENSAT = 259, 260, 261, 280
NOFOLLOW = 256
SAMPLE = (100, 12345, 200, 54321)
NANOS = (300, 987654321, 400, 123456789)


def sequence(ns, target, name, mode, mask):
    token = C.create_string_buffer(name)
    addr = C.addressof(token)
    expected = 0o100000 | (mode & 0o1777 & ~mask)
    for rc in (0, -17):
        if target:
            libc, fd = target
            got = sem.syscall(libc, MKNODAT, TAG | fd, addr, TAG | mode, MASK)
            require(got == rc, f"Linux mknodat got {got} expected {rc}")
            st = os.stat(name, dir_fd=fd)
            require(st.st_mode == expected and st.st_size == 0 and st.st_nlink == 1,
                    "Linux created file")
        nodes.verify(ns, MKNODAT, mode, rc, slot=1, mask=mask, name=name, root=0,
                     pos=4095 - len(name))
    for uid, gid, flags in ((LOW, LOW, 0), (0, LOW, NOFOLLOW), (LOW, 0, NOFOLLOW)):
        if target:
            actual_uid = os.geteuid() if not uid else LOW
            actual_gid = os.getegid() if not gid else LOW
            got = sem.syscall(libc, FCHOWNAT, TAG | fd, addr, TAG | actual_uid,
                              TAG | actual_gid, TAG | flags)
            st = os.stat(name, dir_fd=fd)
            require(got == 0 and (st.st_uid, st.st_gid) == (os.geteuid(), os.getegid()),
                    "Linux unchanged ownership")
        owners.verify(ns, FCHOWNAT, uid, gid, 0, fd=0, name=name, flags=flags)
    for nr, fields, flags, rc in (
            (FUTIMESAT, SAMPLE, 0, 0), (UTIMENSAT, NANOS, NOFOLLOW, 0),
            (UTIMENSAT, (0, times.OMIT, 401, 83), 0, 0),
            (FUTIMESAT, (0, 1000000, 5, 7), 0, -22),
            (UTIMENSAT, (9, 1000000000, 0, 1), 0, -22)):
        record = times.verify(ns, nr, fields, rc, name=name, fd=0, inode=2, flags=flags,
                              position=4064)
        if target:
            pair = C.create_string_buffer(times.encode(nr, fields))
            got = sem.syscall(libc, nr, TAG | fd, addr, C.addressof(pair), TAG | flags)
            require(got == rc, f"Linux timestamps {nr} got {got} expected {rc}")
            st = os.stat(name, dir_fd=fd)
            actual = st.st_atime_ns, st.st_mtime_ns
            a, ns_a, m, ns_m = record
            require(actual == (a * 10**9 + ns_a, m * 10**9 + ns_m), "Linux file timestamps")


def exercise(ns, libc=None):
    if libc:
        os.mkdir("other")
    for kind, mask, name in itertools.product(range(4), (0, 0o022, 0o077), (b"f", b"n" * 31)):
        sy.setup(ns, (0, 1))
        ns.ctx[times.TIMES:times.TIMES + 64] = bytes(64)
        ns.ctx[create.dirs.task.STATE] = create.dirs.task.record(mask)
        if kind == 0:
            target = root.open_root(ns, 0, OPEN, b".", DIRECTORY, 0, libc=libc)
        elif kind == 1:
            target = paths.open_path(ns, OPENAT, b".", PATH, 0, libc=libc)
        else:
            target = tree.open_tree(ns, b".", 0, 0, number=428 if kind == 2 else 467, libc=libc)
        if target:
            previous = os.getcwd()
            os.chdir("other")
            os.umask(mask)
        try:
            sequence(ns, target, name, 0o100666 if kind & 1 else 0o666, mask)
        finally:
            if target:
                os.chdir(previous)
                os.close(target[1])
                Path(os.fsdecode(name)).unlink(missing_ok=True)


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
    for pos, pair in ((97, SAMPLE), (137, NANOS)):
        for i, value in enumerate(pair):
            code.append(f"movq $0x{value:x}, {BASE + pos + 8 * i:#x}")
            struct.pack_into("<Q", page, pos + 8 * i, value)
    micros = 100, 12345000, 200, 54321000
    page[201:345] = times.stamped(links.record(262, 2, 0o100644, 0), micros)
    page[391:647] = times.stamped(links.record(332, 2, 0o100644, 0), NANOS)
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (OPENAT, (CWD, BASE + 57, PATH, 0), 0),
        (MKNODAT | TAG, (TAG, BASE + 8, 0o100666, 0), 0),
        (MKNODAT, (0, BASE + 8, 0o600, 0), -17),
        (FCHOWNAT, (0, BASE + 8, LOW, LOW, NOFOLLOW), 0),
        (FUTIMESAT, (0, BASE + 8, BASE + 97), 0),
        (262, (0, BASE + 8, BASE + 201, 0), 0),
        (32, (0,), 1), (3, (0,), 0),
        (UTIMENSAT, (1, BASE + 8, BASE + 137, NOFOLLOW), 0),
        (332, (1, BASE + 8, 0, 0x7ff, BASE + 391), 0),
        (263, (1, BASE + 8, 0), 0),
        (FUTIMESAT, (1, BASE + 8, BASE + 97), -2),
        (UTIMENSAT, (1, BASE + 8, BASE + 137, 0), -2),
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
    (output / "root-attributes-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

