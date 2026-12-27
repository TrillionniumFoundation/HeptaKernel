#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check both directory descriptors for renameat and renameat2 against Linux."""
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
import test_disk_init_root_mutations as parent
import test_disk_init_open_tree as tree
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_root_rename import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD, PATH = create.CWD, os.O_PATH
DIRECTORY = os.O_DIRECTORY
OPEN, OPENAT = 2, 257
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


RENAMEAT, RENAMEAT2 = 264, 316
NOREPLACE, EXCHANGE = 1, 2
ONE, TWO, THREE = b"first", b"second", b"third"
INITIAL = ((ONE, 0o710), (TWO, 0o755))


def rename(ns, targets, nr, left, right, source, dest, flags=0, rc=0, *, edge=False):
    pos, tail = 17, (4095 - len(dest) if edge else 109)
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    page[pos:pos + len(source) + 1] = source + b"\0"
    page[tail:tail + len(dest) + 1] = dest + b"\0"
    if rc == 0:
        entries = {name: (i, mode) for i, (name, mode) in enumerate(INITIAL)}
        index, mode = entries[source]
        start = create.dirs.DIR + 48 * index
        ctx[start:start + 48] = create.dirs.row(dest, mode)
        if flags == EXCHANGE:
            other, other_mode = entries[dest]
            here = create.dirs.DIR + 48 * other
            ctx[here:here + 48] = create.dirs.row(source, other_mode)
    if targets:
        old, new = C.create_string_buffer(source), C.create_string_buffer(dest)
        real = [item[1] for item in targets]
        libc = targets[0][0]

        def state():
            result = {}
            for path in (ONE, TWO, THREE):
                try:
                    info = os.stat(path, dir_fd=real[0], follow_symlinks=False)
                except FileNotFoundError:
                    continue
                result[path] = (info.st_ino, info.st_mode)
            return result

        expected = state()
        got = sem.syscall(libc, nr, TAG | real[left], C.addressof(old),
                          TAG | real[right], C.addressof(new), TAG | flags)
        require(got == rc, f"Linux rename {nr} {source} {dest} {flags} got {got} expected {rc}")
        if not rc:
            if flags == EXCHANGE:
                expected[source], expected[dest] = expected[dest], expected[source]
            else:
                expected[dest] = expected.pop(source)
        require(state() == expected, "Linux directory identities")
    args = TAG | left, BASE + pos, TAG | right, BASE + tail, TAG | flags
    sem.frame_check(ns, nr, args, page, page, ctx, rc)


def regular(ns, libc, nr, slot, oldfd, newfd):
    sy.setup(ns, (slot,))
    ref = tree.open_tree(ns, b".", 0, 0, slot=slot, libc=libc)
    name, new = create.lifetime.NAMES[1 - slot], b"moved"
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    page[11:12 + len(name)] = name + b"\0"
    page[49:50 + len(new)] = new + b"\0"
    struct.pack_into("<QQ32s", ctx, 65600 + (1 - slot) * 48, 2 - slot, len(new), new)
    flags = NOREPLACE if nr == RENAMEAT2 else 0
    args = TAG | oldfd, BASE + 11, TAG | newfd, BASE + 49, TAG | flags
    try:
        if ref:
            fd = ref[1]
            label, dest = C.create_string_buffer(name), C.create_string_buffer(new)
            Path(os.fsdecode(name)).write_bytes(b"data")
            previous = os.stat(name).st_ino
            got = sem.syscall(libc, nr, TAG | (fd if oldfd == 0 else CWD), C.addressof(label),
                              TAG | (fd if newfd == 0 else CWD), C.addressof(dest), TAG | flags)
            require(got == 0 and not os.path.exists(name) and os.stat(new).st_ino == previous,
                    "Linux mixed descriptor rename")
        sem.frame_check(ns, nr, args, page, page, ctx, 0)
    finally:
        if ref:
            os.close(ref[1])
            Path(os.fsdecode(name)).unlink(missing_ok=True)
            Path(os.fsdecode(new)).unlink(missing_ok=True)


def exercise(ns, libc=None):
    if libc:
        os.mkdir("other")
    for nr, slot, pair in itertools.product((RENAMEAT, RENAMEAT2), (0, 1),
                                             ((0, 0), (CWD, 0), (0, CWD))):
        regular(ns, libc, nr, slot, *pair)
    cases = (
        (RENAMEAT, ONE, THREE, 0, 0),
        (RENAMEAT, ONE, ONE, 0, 0),
        (RENAMEAT2, TWO, THREE, NOREPLACE, 0),
        (RENAMEAT2, ONE, TWO, NOREPLACE, -17),
        (RENAMEAT2, ONE, TWO, EXCHANGE, 0),
        (RENAMEAT2, TWO, THREE, EXCHANGE, -2),
        (RENAMEAT2, ONE, TWO, EXCHANGE | NOREPLACE, -22),
        (RENAMEAT2, THREE, ONE, 0, -2),
    )
    for left, right, edge, item in itertools.product((0, 1), (0, 1), (False, True), cases):
        sy.setup(ns, (0, 1))
        targets = []
        try:
            a = tree.open_tree(ns, b".", 0, 0, libc=libc)
            if a:
                targets.append(a)
            b = root.open_root(ns, 1, OPEN, b".", DIRECTORY, 1, libc=libc)
            if b:
                targets.append(b)
            for i, (name, mode) in enumerate(INITIAL):
                start = create.dirs.DIR + 48 * i
                ns.ctx[start:start + 48] = create.dirs.row(name, mode)
                if libc:
                    os.mkdir(name)
                    os.chmod(name, mode)
            if libc:
                previous = os.getcwd()
                os.chdir("other")
            try:
                rename(ns, targets, item[0], left, right, *item[1:], edge=edge)
            finally:
                if libc:
                    os.chdir(previous)
        finally:
            if libc:
                for target in targets:
                    os.close(target[1])
                for name in (ONE, TWO, THREE):
                    if os.path.isdir(name):
                        os.rmdir(name)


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
    for pos, word in ((91, ONE), (101, TWO), (111, THREE)):
        value = int.from_bytes(word, "little")
        code.extend([f"movabs $0x{value:x}, %rax", f"movq %rax, {BASE + pos:#x}"])
        struct.pack_into("<Q", page, pos, value)
    page[201:345] = create.dirs.metadata(0, 0o710)
    page[391:535] = create.dirs.metadata(1, 0o755)
    page[601:745] = create.dirs.metadata(0, 0o710)
    a, b, c = BASE + 91, BASE + 101, BASE + 111
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (428, (CWD, BASE + 57, 0), 0), (OPEN, (BASE + 57, DIRECTORY, 0), 1),
        (258, (0, a, 0o710), 0), (258, (1, b, 0o755), 0),
        (RENAMEAT2, (0, a, 1, b, NOREPLACE), -17),
        (RENAMEAT2 | TAG, (TAG, a, TAG | 1, b, EXCHANGE), 0),
        (262, (0, b, BASE + 201, 0), 0), (262, (1, a, BASE + 391, 0), 0),
        (RENAMEAT, (1, b, 0, c), 0), (262, (1, c, BASE + 601, 0), 0),
        (RENAMEAT2, (1, b, 0, a, EXCHANGE), -2),
        (RENAMEAT2, (0, c, 1, b, NOREPLACE), 0),
        (263, (1, b, 512), 0), (263, (0, a, 512), 0),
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
    (output / "root-rename-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

