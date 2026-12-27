#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check fanotify links before and after notification delivery."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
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
import test_disk_init_proc_links as proc
import test_disk_init_symlink as sy
import test_disk_init_fanotify_init as groups
import test_disk_init_fanotify_mark as parent
from test_disk_init_credential_guest import check
from build_disk_init_fanotify_links import build, require

BASE, TAG, LOW = create.BASE, create.TAG, ep.LOW
READLINK, READLINKAT, FD = proc.READLINK, proc.READLINKAT, proc.FD
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks, selector_checks = parent.abi_checks, parent.selector_checks
NAME = b"anon_inode:[fanotify]"


def inspect(ns, target):
    libc, descriptor = target if target else (None, 0)
    actual = FD + str(descriptor).encode()
    for nr in (READLINK, READLINKAT):
        for count in (*range(26), 64, LOW):
            proc.verify(ns, nr, FD + b"0", NAME, count, actual=actual, libc=libc)
        proc.verify(ns, nr, FD + b"0", NAME, out=0, actual=actual, libc=libc)
        if not target:
            for at in range(4070, 4097):
                proc.verify(ns, nr, FD + b"0", NAME, out=BASE + at)


def exercise(ns, libc=None):
    for slot in (0, 1):
        sy.setup(ns, (slot,))
        name = b"first" if not slot else b"second"
        sy.verify(ns, sy.SYMLINK, b"../beta", name, slot=slot, libc=libc)
        proc.verify(ns, READLINK, name, b"../beta", libc=libc)
        proc.verify(ns, READLINKAT, name, b"../beta", 3, libc=libc)
        target = parent.prepare(ns, slot, libc)
        try:
            if target:
                with open(create.lifetime.NAMES[1 - slot], "wb") as item:
                    item.write(b"test")
            inspect(ns, target)
            parent.change(ns, slot, parent.ADD, parent.OPEN, linux=target)
            real = parent.ordinary(ns, slot, 2, linux=target)
            try:
                inspect(ns, target)
            finally:
                if real is not None:
                    os.close(real)
            parent.read(ns, slot, parent.SIZE, target)
            inspect(ns, target)
        finally:
            if target:
                os.close(target[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    before = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.chdir(tmp)
            exercise(ns, libc)
        finally:
            os.chdir(before)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for pos, value in ((91, FD + b"0"), (111, FD + b"1")):
        pair = value.ljust(16, b"\0")
        for i in (0, 8):
            data = int.from_bytes(pair[i:i + 8], "little")
            code.extend([f"movabs ${data:#x}, %rax", f"movq %rax, {BASE + pos + i:#x}"])
        page[pos:pos + 16] = pair
    page[271:275] = b"beta"
    page[301:301 + len(NAME)] = NAME
    page[341:341 + len(NAME)] = NAME
    page[381:398] = NAME[:17]
    calls = [
        (87, (BASE,), 0), (sy.SYMLINK, (BASE + 8, BASE), 0),
        (READLINK, (BASE, BASE + 271, 64), 4), (87, (BASE,), 0),
        (groups.INIT, (parent.GROUP, 0), 0),
        (READLINK, (BASE + 91, BASE + 301, 64), len(NAME)),
        (parent.MARK, (0, parent.ADD, parent.OPEN, parent.CWD, BASE + 8), 0),
        (2, (BASE + 8, 0, 0), 1), (3, (1,), 0),
        (32, (0,), 1), (3, (0,), 0),
        (READLINK, (BASE + 91, BASE + 341, 64), -2),
        (READLINKAT | TAG, (LOW, BASE + 111, BASE + 341, TAG | 64), len(NAME)),
        (READLINK, (BASE + 111, BASE + 381, 17), 17),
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
    (output / "fanotify_links-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

