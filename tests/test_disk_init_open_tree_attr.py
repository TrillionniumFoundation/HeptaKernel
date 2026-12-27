#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare optional mount attribute handling against raw Linux open_tree_attr."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_file_create as create
import test_disk_init_msg_queue as queue
import test_disk_init_event_poll as ep
import test_disk_init_open_tree as parent
import test_disk_init_symlink as sy
import test_disk_init_root_open as root
from test_disk_init_credential_guest import check
from build_disk_init_open_tree_attr import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
TREE, CWD, PATH = 467, create.CWD, os.O_PATH
CLOEXEC, NOFOLLOW, EMPTY, NO_AUTOMOUNT = os.O_CLOEXEC, 256, 4096, 2048
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, TREE}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset(), metadata_only=frozenset()):
    return parent.selector_checks(library, extra=extra, metadata_only=metadata_only | {TREE})


ATTR = BASE + 256


def exercise(ns, libc=None):
    for slot, flags, path in itertools.product((0, 1), (0, CLOEXEC, NOFOLLOW | NO_AUTOMOUNT),
                                              (b".", b"/", b"")):
        if not path:
            flags |= EMPTY
        sy.setup(ns, (slot,))
        fd = CWD if path != b"/" else LOW
        target = parent.open_tree(ns, path, flags, 0, slot=slot, fd=fd, libc=libc, number=TREE)
        try:
            parent.flags_at(ns, 0, flags, target)
            root.inspect(ns, 0, BASE + 55, target)
            parent.operation(ns, 217, 0, BASE, 256, -9, target)
            parent.operation(ns, 81, 0, 0, 0, 0, target)
        finally:
            if target:
                os.close(target[1])
    unprivileged = True
    if libc:
        lines = Path("/proc/self/status").read_text().splitlines()
        caps = next(line.split()[1] for line in lines if line.startswith("CapEff:"))
        unprivileged = not (int(caps, 16) & (1 << 21))
    for path, attr, size in itertools.product((b".", b"", None), (0, ATTR),
                                             (0, 1, 31, 32, 33, 64, 4095, 4096, 4097,
                                              1 << 32, MASK)):
        if path and not attr and not size:
            continue
        if not attr and size:
            rc = -22
        elif not path:
            rc = -2 if path == b"" else -14
        elif size < 32:
            rc = -22
        elif size > 4096:
            rc = -7
        elif unprivileged:
            rc = -1
        else:
            continue
        sy.setup(ns, (0,))
        parent.open_tree(ns, path, 0, rc, number=TREE, attr=attr, size=size, libc=libc)
    sy.setup(ns, (0, 1))
    first = parent.open_tree(ns, b".", 0, 0, libc=libc)
    second = None
    try:
        second = parent.open_tree(ns, b"", EMPTY | CLOEXEC, 1, number=TREE, slot=1, fd=0,
                                  actual=first[1] if first else None, libc=libc)
        parent.flags_at(ns, 1, CLOEXEC, second)
        root.inspect(ns, 1, BASE + 3917, second)
    finally:
        for item in (second, first):
            if item:
                os.close(item[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    sy.setup(ns, ())
    parent.open_tree(ns, b".", 0, -28, number=TREE)
    sy.setup(ns, (1,))
    for nr, flags in itertools.product((parent.TREE, TREE), (1, 2, 3)):
        parent.open_tree(ns, b".", flags, -95, number=nr)
    for size in range(4097):
        rc = -22 if size < 32 else -1
        parent.open_tree(ns, b".", 0, rc, number=TREE, attr=ATTR, size=size)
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
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (TREE, (CWD, 0, 0, 0, 1), -22),
        (TREE, (CWD, BASE + 57, 0, ATTR, 31), -22),
        (TREE, (CWD, BASE + 57, 0, ATTR, 32), -1),
        (TREE, (CWD, BASE + 57, 0, ATTR, 4097), -7),
        (TREE | TAG, (TAG | LOW, BASE + 59, TAG | CLOEXEC, 0, 0), 0),
        (72, (0, 1), 1), (72, (0, 3), PATH), (5, (0, BASE + 303), 0),
        (TREE, (0, BASE + 58, EMPTY, 0, 0), 1), (3, (0,), 0),
        (81, (1,), 0), (217, (1, BASE + 801, 64), -9),
        (72, (1, 1), 0), (72, (1, 3), PATH), (3, (1,), 0),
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
    (output / "open-tree-attr-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

