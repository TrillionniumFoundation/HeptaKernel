#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare named queue lookup, exclusive creation and permission folding."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import errno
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
import test_disk_init_accounting_ops as tasks
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_msg_send as send
import test_disk_init_msg_receive as receive
import test_disk_init_msg_copy as parent
from test_disk_init_credential_guest import check
from build_disk_init_msg_key import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
CREATE, EXCL = 0o1000, 0o2000
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def permissions(mode, flags):
    required = (flags | (flags >> 3) | (flags >> 6)) & 7
    return required & ~(mode >> 6) == 0


def lookup(ns, key, flags, *, linux=None):
    ctx = bytearray(ns.ctx)
    ident, mode, cap, stored, sent, read, current = queue.state(ctx)
    if not queue.valid(ctx):
        rc = -5
    elif mode and current == key and key:
        rc = ident if permissions(mode, flags) else -13
        if flags & CREATE and flags & EXCL:
            rc = -17
    elif key and not flags & CREATE:
        rc = -2
    elif mode:
        rc = -28
    elif ident >= 1 << 31:
        rc = -75
    else:
        rc = ident
        queue.update(ctx, ident, 512 | (flags & 511), key=key)
    args = TAG | key, TAG | flags, MASK, MASK
    if linux:
        libc, real = linux
        require(mode and current == key and key, "Linux lookup of owned queue only")
        got = sem.syscall(libc, queue.GET, *args[:2])
        require(got == (real if rc == ident else rc), f"Linux lookup {flags} got {got} expected {rc}")
    sem.frame_check(ns, queue.GET, args, frames.PAGE, frames.PAGE, ctx, rc)
    return rc


def host_checks(path):
    ns = queue.fixture(path)
    key = 0xfffffffe
    for owner in range(8):
        queue.update(ns.ctx, 7, 512 | (owner << 6) | 63, key=key)
        for mode in range(512):
            lookup(ns, key, mode)
            lookup(ns, key, mode | CREATE)
        for other, flags in itertools.product((key, 0, 1), (0, EXCL, CREATE, EXCL | CREATE)):
            lookup(ns, other, flags)
    for key in (0, 1, 0x7fffffff, 1 << 31, queue.LOW):
        for ident in (0, 1, 32768, 0x7fffffff, 1 << 31):
            queue.update(ns.ctx, ident, 0, 0)
            rc = lookup(ns, key, 0o600 | CREATE | EXCL)
            if rc >= 0:
                queue.verify(ns, queue.CTL, ident, queue.STAT)
                lookup(ns, key, 0)
                send.send(ns, ident, 17, 13)
                lookup(ns, key, CREATE | EXCL)
                queue.verify(ns, queue.CTL, ident, queue.REMOVE)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = queue.fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    flags = CREATE | EXCL | 0o600
    for attempt in range(32):
        key = int.from_bytes(os.urandom(4), "little") or 1
        real = sem.syscall(libc, queue.GET, key, flags)
        if real >= 0:
            break
        require(real == -errno.EEXIST, "Linux exclusive allocation")
    else:
        raise ValueError("no free Linux key")
    try:
        ident = lookup(ns, key, flags)
        require(ident >= 0, "guest queue allocation")
        linux = libc, real
        for mode in (0o400, 0o600, 0o700):
            queue.verify(ns, queue.CTL, ident, queue.SET, mode=mode, linux=linux)
            queue.verify(ns, queue.CTL, ident, queue.STAT, linux=linux)
            for requested in (0, 1, 2, 4, 0o20, 0o40, 0o100, 0o200, 0o400, 0o777):
                for extra in (0, CREATE, EXCL, CREATE | EXCL):
                    lookup(ns, key, requested | extra, linux=linux)
        send.send(ns, ident, 7, 16, linux=linux)
        lookup(ns, key, 0o600, linux=linux)
        receive.receive(ns, ident, 7, 16, linux=linux)
    finally:
        require(sem.syscall(libc, queue.CTL, real, queue.REMOVE, 0) == 0, "remove Linux queue")
    queue.verify(ns, queue.CTL, ident, queue.REMOVE)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    key = 0x80001234
    ptr = send.place(code, page, 3, 7)
    page[101:125] = page[3:27]
    queue.configure(code, page, 201, 0o400, 16)
    page[401:401 + queue.SIZE] = queue.record(0, 0o600, key=key)
    page[601:601 + queue.SIZE] = queue.record(1, 0o400, key=key)
    exclusive = CREATE | EXCL | 0o600
    calls = [
        (queue.GET, (key, 0), -2), (queue.GET | TAG, (TAG | key, TAG | exclusive), 0),
        (queue.GET, (key, exclusive), -17), (queue.GET, (key, EXCL), 0),
        (queue.GET, (key, 0o001), -13), (queue.GET, (key, 0o006), 0),
        (queue.GET, (key + 1, 0), -2), (queue.GET, (key + 1, CREATE), -28),
        (queue.CTL, (0, queue.STAT, BASE + 401), 0),
        (send.SEND, (0, ptr, 16, send.NOWAIT), 0), (queue.GET, (key, CREATE | 0o600), 0),
        (receive.RECEIVE, (0, BASE + 101, 16, 7, send.NOWAIT), 16),
        (queue.CTL, (0, queue.SET, BASE + 201), 0),
        (queue.GET, (key, 0o020), -13), (queue.GET, (key, 0o004), 0),
        (queue.CTL, (0, queue.REMOVE, 0), 0), (queue.GET, (key, 0), -2),
        (queue.GET, (key, CREATE | 0o400), 1), (queue.GET, (key, 0), 1),
        (queue.CTL, (1, queue.STAT, BASE + 601), 0), (queue.CTL, (1, queue.REMOVE, 0), 0),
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
    (output / "msg_key-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

