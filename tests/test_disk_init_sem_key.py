#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check key lookup and exclusivity for private and named semaphore sets."""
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
import test_disk_init_shm_info as parent
import test_disk_init_msg_key as keys
import test_disk_init_sem_metadata as metadata
from test_disk_init_credential_guest import check
from build_disk_init_sem_key import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
CREATE, EXCL, KEY = keys.CREATE, keys.EXCL, 119464
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def fixture(path):
    ns = sem.fixture(path)
    ns.ctx[KEY - 1:KEY + 5] = b"L" + bytes(4) + b"R"
    return ns


def current(ctx):
    return struct.unpack_from("<I", ctx, KEY)[0]


def lookup(ns, key, count, flags, *, linux=None):
    ctx = bytearray(ns.ctx)
    ident, mode, value, pid = sem.state(ctx)
    prior = current(ctx)
    if not sem.valid(ident, mode, value, pid):
        rc = -5
    elif count > 1:
        rc = -22
    elif mode and key and prior == key:
        rc = ident if keys.permissions(mode, flags) else -13
        if flags & CREATE and flags & EXCL:
            rc = -17
    elif key and not flags & CREATE:
        rc = -2
    elif not count:
        rc = -22
    elif mode:
        rc = -28
    elif ident >= 1 << 31:
        rc = -75
    else:
        rc = ident
        sem.update(ctx, ident, 512 | (flags & 511), 0, 0)
        struct.pack_into("<I", ctx, KEY, key)
    args = TAG | key, TAG | count, TAG | flags, MASK
    if linux:
        libc, real = linux
        require(mode and key and prior == key and count <= 1, "Linux lookup of owned set")
        got = sem.syscall(libc, sem.GET, *args[:3])
        require(got == (real if rc == ident else rc),
                f"Linux semget {args} got {got} expected {rc}")
    sem.frame_check(ns, sem.GET, args, frames.PAGE, frames.PAGE, ctx, rc)
    return rc


def remove(ns, ident):
    ctx = bytearray(ns.ctx)
    expected = bytearray(frames.PAGE)
    args = TAG | ident, 0, sem.REMOVE, 0
    rc = sem.apply(ctx, expected, sem.CTL, args)
    if not rc:
        struct.pack_into("<I", ctx, KEY, 0)
    sem.frame_check(ns, sem.CTL, args, frames.PAGE, expected, ctx, rc)


def status(ns, cmd, *, offset=3, linux=None):
    ident, mode, value, pid = sem.state(ns.ctx)
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    rc = metadata.apply(ctx, page, ident, cmd, BASE + offset)
    if rc >= 0:
        struct.pack_into("<I", page, offset, current(ctx))
    args = TAG | ident, 0, TAG | cmd, BASE + offset
    if linux:
        libc, real = linux
        require(0 <= offset <= 4096 - metadata.SIZE and rc >= 0, "Linux status span")
        data = C.create_string_buffer(bytes(frames.PAGE), len(page))
        got = sem.syscall(libc, sem.CTL, real, 0, cmd, C.addressof(data) + offset)
        require(got == (0 if cmd == metadata.STAT else real), "Linux status result")
        actual = bytearray(data.raw)
        ids = struct.unpack_from("<4I", actual, offset + 4)
        seq, = struct.unpack_from("<H", actual, offset + 24)
        changed, = struct.unpack_from("<q", actual, offset + 64)
        require(ids == (os.geteuid(), os.getegid()) * 2, "Linux set owner")
        require(seq in (real >> 15, real >> 24) and changed > 0, "Linux sequence and time")
        actual[offset + 4:offset + 20] = bytes(16)
        struct.pack_into("<H", actual, offset + 24, ident >> 15)
        struct.pack_into("<q", actual, offset + 64, 0)
        require(actual == page, "Linux status key or metadata differs")
    sem.frame_check(ns, sem.CTL, args, frames.PAGE, page, ctx, rc)


def host_checks(path):
    ns = fixture(path)
    key = 0xfffffffe
    for owner in range(8):
        ident = lookup(ns, key, 1, CREATE | (owner << 6) | 63)
        for mode in range(512):
            lookup(ns, key, 0, mode)
            lookup(ns, key, 1, mode | CREATE)
        for other, count, flags in itertools.product(
                (key, 0, 1), (0, 1, 2, sem.LOW), (0, EXCL, CREATE, EXCL | CREATE)):
            lookup(ns, other, count, flags)
        status(ns, metadata.STAT)
        status(ns, metadata.ANY)
        remove(ns, ident ^ 1)
        remove(ns, ident)
    for key in (0, 1, 0x7fffffff, 1 << 31, sem.LOW):
        for ident in (0, 1, 32768, 0x7fffffff, 1 << 31):
            sem.update(ns.ctx, ident, 0, 0, 0)
            rc = lookup(ns, key, 1, 0o600 | CREATE | EXCL)
            if rc >= 0:
                sem.verify(ns, sem.CTL, ident, 0, sem.SET, 119)
                lookup(ns, key, 0, 0)
                for cmd, off in itertools.product((metadata.STAT, metadata.INDEX, metadata.ANY),
                                                   (0, 3, 3992, 3993)):
                    status(ns, cmd, offset=off)
                remove(ns, ident)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    flags = CREATE | EXCL | 0o600
    for attempt in range(32):
        key = int.from_bytes(os.urandom(4), "little") or 1
        real = sem.syscall(libc, sem.GET, key, 1, flags)
        if real >= 0:
            break
        require(real == -errno.EEXIST, "Linux exclusive allocation")
    else:
        raise ValueError("no free Linux key")
    try:
        ident = lookup(ns, key, 1, flags)
        require(ident >= 0, "guest set allocation")
        linux = libc, real
        sem.verify(ns, sem.CTL, ident, 0, sem.SET, 37, linux=linux)
        for count, requested, extra in itertools.product(
                (0, 1), (0, 1, 2, 4, 0o20, 0o40, 0o100, 0o200, 0o400, 0o777),
                (0, CREATE, EXCL, CREATE | EXCL)):
            lookup(ns, key, count, requested | extra, linux=linux)
        for cmd, off in itertools.product((metadata.STAT, metadata.INDEX, metadata.ANY),
                                         (0, 3, 3992)):
            status(ns, cmd, offset=off, linux=linux)
        sem.verify(ns, sem.CTL, ident, 0, sem.VALUE, linux=linux)
    finally:
        require(sem.syscall(libc, sem.CTL, real, 0, sem.REMOVE, 0) == 0, "remove Linux set")
    remove(ns, ident)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    key = 0x80001234
    for offset, ident in ((101, 0), (3992, 1)):
        data = metadata.record(ident, 0o600)
        struct.pack_into("<I", data, 0, key)
        page[offset:offset + len(data)] = data
    exclusive = CREATE | EXCL | 0o600
    calls = [
        (sem.GET, (key, 0, 0), -2), (sem.GET, (key, 0, exclusive), -22),
        (sem.GET | TAG, (TAG | key, TAG | 1, TAG | exclusive), 0),
        (sem.GET, (key, 1, exclusive), -17), (sem.GET, (key, 0, EXCL), 0),
        (sem.GET, (key, 0, 0o001), -13), (sem.GET, (key, 0, 0o006), 0),
        (queue.GET, (key, exclusive), 0),
        (sem.CTL, (0, 0, sem.SET, 113), 0),
        (sem.CTL, (0, 0, metadata.STAT, BASE + 101), 0),
        (sem.GET, (key, 1, CREATE | 0o600), 0), (sem.CTL, (0, 0, sem.VALUE, 0), 113),
        (sem.CTL, (0, 0, sem.REMOVE, 0), 0), (sem.GET, (key, 0, 0), -2),
        (queue.GET, (key, 0), 0), (queue.CTL, (0, queue.REMOVE, 0), 0),
        (sem.GET, (key, 1, exclusive), 1), (sem.GET, (key, 0, 0), 1),
        (sem.CTL, (1, 0, metadata.ANY, BASE + 3992), 1),
        (sem.CTL, (1, 0, sem.VALUE, 0), 0), (sem.CTL, (1, 0, sem.REMOVE, 0), 0),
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
    (output / "sem_key-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

