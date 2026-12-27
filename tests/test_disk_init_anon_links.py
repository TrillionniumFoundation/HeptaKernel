#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare anonymous descriptor names with native Linux process links."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_file_create as create
import test_disk_init_msg_queue as queue
import test_disk_init_event_poll as ep
import test_disk_init_proc_links as parent
import test_disk_init_root_open as root
import test_disk_init_event_counter as event
import test_disk_init_timerfd as timer
import test_disk_init_signalfd as signal
import test_disk_init_inotify_init as notify
import test_disk_init_pidfd_open as pidfd
from test_disk_init_credential_guest import check
from build_disk_init_anon_links import build, require

BASE, TAG, LOW = create.BASE, create.TAG, ep.LOW
READLINK, READLINKAT, FD = parent.READLINK, parent.READLINKAT, parent.FD
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks, selector_checks = parent.abi_checks, parent.selector_checks
NAMES = (b"anon_inode:[eventfd]", b"anon_inode:[eventpoll]", b"anon_inode:[timerfd]",
         b"anon_inode:[signalfd]", b"anon_inode:inotify", b"anon_inode:[pidfd]")


def links(ns, index, fd, real, libc=None):
    name = NAMES[index]
    path = FD + str(fd).encode()
    actual = FD + str(real).encode() if libc else None
    for nr in (READLINK, READLINKAT):
        for count in (0, 1, 7, 8, 9, 15, 16, 17, len(name) - 1, len(name), 64, LOW):
            parent.verify(ns, nr, path, name, count, actual=actual, libc=libc)
        parent.verify(ns, nr, path, name, out=0, actual=actual, libc=libc)
        if not libc:
            for pos in (4096 - len(name), 4097 - len(name), 4095, 31):
                parent.verify(ns, nr, path, name, out=BASE + pos)


def exercise(ns, libc=None):
    for slot in (0, 1):
        for index in (0, 2, 3, 4, 5):
            if index == 0:
                fd = event.allocate(ns, event.EVENT2, 7, slot, slot, linux=libc)
            elif index == 2:
                fd = timer.allocate(ns, 1, event.NONBLOCK, slot, linux=libc)
            elif index == 3:
                io = (libc, LOW) if libc else None
                fd = signal.control(ns, signal.NEW, slot=slot, linux=io)
            elif index == 4:
                fd = notify.allocate(ns, slot=slot, linux=libc)
            else:
                root.mq.prepare(ns, (slot,))
                task = pidfd.allocate(ns, slot, 1, slot * pidfd.THREAD, 0, libc=libc)
                fd = task[1] if task else 0
            try:
                links(ns, index, 0, fd, libc)
                if index == 4 and not libc:
                    notify.seed(ns.ctx, slot, notify.ignored(7))
                    links(ns, index, 0, fd)
            finally:
                if libc:
                    os.close(fd)
    counter = ep.prepare(ns, linux=libc)
    try:
        poll = ep.allocate(ns, ep.CREATE1, 0, linux=libc)
        try:
            links(ns, 1, 1, poll, libc)
            links(ns, 0, 0, counter, libc)
        finally:
            if libc:
                os.close(poll)
    finally:
        if libc:
            os.close(counter)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    for pos, value in ((91, FD + b"0"), (111, FD + b"1")):
        pair = value.ljust(16, b"\0")
        for i in (0, 8):
            data = int.from_bytes(pair[i:i + 8], "little")
            code.extend([f"movabs ${data:#x}, %rax", f"movq %rax, {BASE + pos + i:#x}"])
        page[pos:pos + 16] = pair
    calls = [(87, (BASE,), 0), (87, (BASE + 8,), 0)]
    specs = ((event.EVENT2, (7, 1)), (ep.CREATE1, (0,)), (timer.CREATE, (1, 0)),
             (signal.NEW, (LOW, BASE + 27, 8, 0)), (notify.INIT1, (0,)), (pidfd.OPEN, (1, 0)))
    for i, (nr, args) in enumerate(specs):
        pos = 300 + i * 32
        name = NAMES[i]
        page[pos:pos + len(name)] = name
        calls.extend([
            (nr, args, 0), (32, (0,), 1), (3, (0,), 0),
            (READLINK, (BASE + 91, BASE + pos, 32), -2),
            (READLINKAT | TAG, (LOW, BASE + 111, BASE + pos, TAG | 32), len(name)),
            (3, (1,), 0),
        ])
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
    (output / "anon_links-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

