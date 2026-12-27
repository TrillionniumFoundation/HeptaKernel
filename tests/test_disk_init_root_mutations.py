#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare mutations relative to ordinary and O_PATH root descriptors with Linux."""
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
import test_disk_init_root_lookup as parent
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_root_mutations import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
DIRECTORY = os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


MKDIRAT, UNLINKAT, FCHMODAT, FCHMODAT2 = 258, 263, 268, 452
REMOVEDIR, NOFOLLOW = 512, 256
DIR = create.dirs.DIR


def update(ns, target, nr, name, value, rc=0, *, entry=0, slot=None, flags=0, edge=False):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    pos = 4095 - len(name) if edge else 21
    page[pos:pos + len(name) + 1] = name + b"\0"
    if rc == 0:
        if slot is None:
            offset = DIR + 48 * entry
            if nr == UNLINKAT:
                ctx[offset:offset + 48] = bytes(48)
                mode = None
            else:
                mode = value & (0o1755 if nr == MKDIRAT else 0o7777)
                ctx[offset:offset + 48] = create.dirs.row(name, mode)
                mode |= 0o40000
        elif nr == UNLINKAT:
            mode = None
            offset = 65600 + 48 * slot
            marker = b"." * (slot + 1)
            struct.pack_into("<QQ32s", ctx, offset, slot + 1, len(marker), marker)
        else:
            mode = 0o100000 | value
            struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, mode)
    if target:
        libc, fd = target
        label = C.create_string_buffer(name)
        got = sem.syscall(libc, nr, TAG | fd, C.addressof(label), TAG | value, TAG | flags)
        require(got == rc, f"Linux relative mutation {nr} {name} {value} got {got} expected {rc}")
        if rc == 0:
            try:
                actual = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
            except FileNotFoundError:
                actual = None
            require(actual == mode, f"Linux mode {actual} expected {mode}")
    args = TAG, BASE + pos, TAG | value, TAG | flags
    sem.frame_check(ns, nr, args, page, page, ctx, rc)


def sequence(ns, target, slot):
    for i, name in enumerate((b"d", b"second", b"n" * 31)):
        update(ns, target, MKDIRAT, name, 0o777, entry=i, edge=True)
        update(ns, target, MKDIRAT, name, 0o600, -17)
        update(ns, target, FCHMODAT, name, 0o711, entry=i)
        update(ns, target, FCHMODAT2, name, 0o570, entry=i, flags=NOFOLLOW, edge=True)
        update(ns, target, FCHMODAT2, name, 0o700, -22, flags=1)
        update(ns, target, UNLINKAT, name, 0, -21)
    for i, name in enumerate((b"d", b"second", b"n" * 31)):
        update(ns, target, UNLINKAT, name, REMOVEDIR, entry=i)
        update(ns, target, UNLINKAT, name, REMOVEDIR, -2)
        update(ns, target, FCHMODAT, name, 0o755, -2)
    regular = create.lifetime.NAMES[1 - slot]
    update(ns, target, MKDIRAT, regular, 0o700, -17)
    update(ns, target, FCHMODAT, regular, 0o701, slot=1 - slot)
    update(ns, target, FCHMODAT2, regular, 0o630, slot=1 - slot, flags=NOFOLLOW)
    update(ns, target, UNLINKAT, regular, REMOVEDIR, -20)
    update(ns, target, UNLINKAT, regular, 0, slot=1 - slot)
    update(ns, target, UNLINKAT, regular, 0, -2)


def exercise(ns, libc=None):
    if libc:
        os.mkdir("other")
    for slot, kind in itertools.product((0, 1), range(4)):
        sy.setup(ns, (slot,))
        ns.ctx[create.dirs.task.STATE] = create.dirs.task.record(0o022)
        if libc:
            regular = create.lifetime.NAMES[1 - slot]
            Path(os.fsdecode(regular)).write_bytes(bytes(parent.SIZES[slot]))
            os.chmod(regular, parent.MODES[slot] & 0o777)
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
            sequence(ns, target, slot)
        finally:
            if target:
                os.chdir(previous)
                os.close(target[1])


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
    code.extend(["movw $46, 0x600039", "movl $0x726964, 0x60005b"])
    page[57:59] = b".\0"
    page[91:95] = b"dir\0"
    page[201:345] = create.dirs.metadata(0, 0o755)
    page[391:535] = create.dirs.metadata(0, 0o701)
    page[601:745] = links.record(262, 2, 0o100640, 13)
    calls = [
        (87, (BASE,), 0), (76, (BASE + 8, 13), 0),
        (OPENAT, (CWD, BASE + 57, PATH, 0), 0),
        (MKDIRAT | TAG, (TAG, BASE + 91, 0o777), 0),
        (262, (0, BASE + 91, BASE + 201, 0), 0),
        (MKDIRAT, (0, BASE + 91, 0o700), -17),
        (FCHMODAT, (0, BASE + 91, 0o700), 0),
        (FCHMODAT2, (0, BASE + 91, 0o701, NOFOLLOW), 0),
        (32, (0,), 1), (3, (0,), 0),
        (262, (1, BASE + 91, BASE + 391, 0), 0),
        (UNLINKAT, (1, BASE + 91, 0), -21),
        (UNLINKAT, (1, BASE + 91, REMOVEDIR), 0),
        (UNLINKAT, (1, BASE + 91, REMOVEDIR), -2),
        (FCHMODAT, (1, BASE + 8, 0o640), 0),
        (262, (1, BASE + 8, BASE + 601, 0), 0),
        (UNLINKAT, (1, BASE + 8, REMOVEDIR), -20),
        (UNLINKAT, (1, BASE + 8, 0), 0),
        (OPENAT, (1, BASE + 8, 0, 0), -2),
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
    (output / "root-mutations-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

