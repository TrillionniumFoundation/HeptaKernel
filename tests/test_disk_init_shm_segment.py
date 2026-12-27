#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare reservation and lifetime for an unattached one-page System V segment."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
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
import test_disk_init_msg_key as parent
from test_disk_init_credential_guest import check
from build_disk_init_shm_segment import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, CTL, STATE, SIZE = 29, 31, 119488, 112
REMOVE, SET, STAT, INDEX, ANY = 0, 1, 2, 13, 15
CREATE, EXCL, LOW = parent.CREATE, parent.EXCL, queue.LOW
DIRECT, LOCAL = {*parent.DIRECT, GET, CTL}, {*parent.LOCAL, GET, CTL}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def fixture(path):
    ns = sem.fixture(path)
    ns.ctx[STATE - 1:STATE + 17] = b"L" + bytes(16) + b"R"
    return ns


def state(ctx):
    return struct.unpack_from("<4I", ctx, STATE)


def update(ctx, ident, mode, length, key):
    struct.pack_into("<4I", ctx, STATE, ident, mode, length, key)


def valid(ident, mode, length, key):
    if not mode:
        return ident <= 1 << 31 and length == key == 0
    return ident < 1 << 31 and 512 <= mode < 1024 and 0 < length <= 4096


def record(ident, mode, length, key):
    data = bytearray(SIZE)
    struct.pack_into("<I", data, 0, key)
    struct.pack_into("<IH", data, 20, mode & 511, ident >> 15)
    struct.pack_into("<Q", data, 48, length)
    struct.pack_into("<I", data, 80, 1)
    return data


def get(ns, key, size, flags, *, linux=None):
    ctx = bytearray(ns.ctx)
    ident, mode, length, prior = state(ctx)
    if not valid(ident, mode, length, prior):
        rc = -5
    elif key and mode and key == prior:
        rc = ident if parent.permissions(mode, flags) else -13
        if size > length:
            rc = -22
        if flags & CREATE and flags & EXCL:
            rc = -17
    elif key and not flags & CREATE:
        rc = -2
    elif not 0 < size <= 4096:
        rc = -22
    elif mode:
        rc = -28
    elif ident >= 1 << 31:
        rc = -75
    elif flags & 0o14000:
        rc = -95
    else:
        update(ctx, ident, 512 | (flags & 511), size, key)
        rc = ident
    args = TAG | key, size, TAG | flags, MASK
    if linux:
        libc, real = linux
        require(key and key == prior and mode, "Linux lookup of owned segment only")
        got = sem.syscall(libc, GET, *args[:3])
        require(got == (real if rc == ident else rc), f"Linux shmget {args} got {got} expected {rc}")
    sem.frame_check(ns, GET, args, frames.PAGE, frames.PAGE, ctx, rc)
    return rc


def apply(ctx, page, first, cmd, ptr):
    ident, mode, length, key = state(ctx)
    if not valid(ident, mode, length, key):
        return -5
    if first >= 1 << 31:
        return -22
    if cmd not in (REMOVE, SET, STAT, INDEX, ANY):
        return -95 if cmd in (3, 11, 12, 14) else -22
    offset = ptr - BASE
    mapped = 0 <= offset <= 4096 - SIZE
    if cmd == SET and not mapped:
        return -14
    indexed = cmd in (INDEX, ANY)
    if not mode or (ident ^ first) & (32767 if indexed else LOW):
        return -22
    if cmd == REMOVE:
        update(ctx, ident + 1, 0, 0, 0)
        return 0
    if cmd == SET:
        uid, gid = struct.unpack_from("<II", page, offset + 4)
        if LOW in (uid, gid):
            return -22
        if uid or gid:
            return -95
        new, = struct.unpack_from("<I", page, offset + 20)
        update(ctx, ident, 512 | (new & 511), length, key)
        return 0
    if cmd != ANY and not mode & 0o400:
        return -13
    if not mapped:
        return -14
    page[offset:offset + SIZE] = record(ident, mode, length, key)
    return ident if indexed else 0


def control(ns, first, cmd, ptr=BASE + 3, *, owner=(0, 0), mode=0o600, linux=None):
    page = bytearray(frames.PAGE)
    at = ptr - BASE
    mapped = 0 <= at <= 4096 - SIZE
    if cmd == SET and mapped:
        struct.pack_into("<II", page, at + 4, *owner)
        struct.pack_into("<I", page, at + 20, mode)
    ctx, expected = bytearray(ns.ctx), page.copy()
    rc = apply(ctx, expected, first, cmd, ptr)
    args = TAG | first, TAG | cmd, ptr, MASK
    if linux:
        libc, real = linux
        require(first == state(ctx)[0] and (mapped or not ptr), "Linux request")
        require(cmd in (SET, STAT, INDEX, ANY), "Linux metadata only")
        host = page.copy()
        if cmd == SET and mapped:
            require(owner == (0, 0), "Linux same owner only")
            struct.pack_into("<II", host, at + 4, os.geteuid(), os.getegid())
        data = C.create_string_buffer(bytes(host), len(host))
        address = C.addressof(data) + at if mapped else 0
        got = sem.syscall(libc, CTL, TAG | real, TAG | cmd, address)
        if cmd in (INDEX, ANY) and got == real:
            got = first
        require(got == rc, f"Linux shmctl {args} got {got} expected {rc}")
        actual = bytearray(data.raw)
        if cmd == SET or rc < 0:
            require(actual == host, "Linux mutated input")
        else:
            ids = struct.unpack_from("<4I", actual, at + 4)
            require(ids == (os.geteuid(), os.getegid()) * 2, "Linux owner")
            seq, = struct.unpack_from("<H", actual, at + 24)
            require(seq in (real >> 15, real >> 24), "Linux sequence")
            changed, pid = struct.unpack_from("<qI", actual, at + 72)
            require(changed > 0 and pid == os.getpid(), "Linux creator")
            actual[at + 4:at + 20] = bytes(16)
            struct.pack_into("<H", actual, at + 24, first >> 15)
            struct.pack_into("<qI", actual, at + 72, 0, 1)
            require(actual == expected, "Linux segment metadata")
    sem.frame_check(ns, CTL, args, page, expected, ctx, rc)
    return rc


@contextmanager
def segment(ns, size, *, named=False):
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    flags = CREATE | EXCL | 0o600
    for attempt in range(32):
        key = (int.from_bytes(os.urandom(4), "little") or 1) if named else 0
        real = sem.syscall(libc, GET, key, size, flags)
        if real >= 0:
            break
        require(named and real == -errno.EEXIST, "Linux exclusive allocation")
    else:
        raise ValueError("no free Linux segment key")
    try:
        ident = get(ns, key, size, flags)
        require(ident >= 0, "guest segment allocation")
        yield ident, key, (libc, real)
    finally:
        require(sem.syscall(libc, CTL, real, REMOVE, 0) == 0, "remove Linux segment")
    require(control(ns, ident, REMOVE) == 0, "remove guest segment")


def host_checks(path):
    ns = fixture(path)
    for key, length, flags in itertools.product(
            (0, 1, LOW), (0, 1, 4096, 4097, MASK), (0, CREATE, CREATE | EXCL, 0o4000, 0o10000)):
        update(ns.ctx, 0, 0, 0, 0)
        get(ns, key, length, flags)
    for mode in range(512):
        ident = get(ns, 9, 4095, mode | CREATE | EXCL)
        require(ident >= 0, "host allocation")
        get(ns, 9, 0, 7)
        get(ns, 9, 4096, mode)
        get(ns, 9, 4096, CREATE | EXCL)
        get(ns, 0, 1, 0)
        control(ns, ident, STAT)
        control(ns, ident, SET, mode=511 - mode)
        control(ns, ident, ANY)
        control(ns, ident, REMOVE)
        control(ns, ident, STAT)
    update(ns.ctx, 17, 0o1600, 4095, 99)
    for at in range(4097):
        control(ns, 17, SET, BASE + at, mode=at)
        control(ns, 17, ANY, BASE + at)
    for ident, cmd, ptr in itertools.product(
            (0, 32767, 32768, 0x7fffffff), (SET, STAT, ANY, INDEX, REMOVE, 7, LOW),
            (0, MASK, BASE, BASE + 3984, BASE + 3985)):
        for first in (ident, ident & 32767, ident ^ 1, ident ^ 32768, LOW):
            update(ns.ctx, ident, 0o1600, 127, 0)
            control(ns, first, cmd, ptr)
    for fields in ((1, 0, 0, 1), (1, 0, 3, 0), (1, 512, 0, 1), (1, 512, 4097, 1),
                   (1 << 31, 0, 0, 0), (LOW, 0, 0, 0)):
        update(ns.ctx, *fields)
        control(ns, 1, STAT)
        get(ns, 0, 1, 0o600)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = fixture(path)
    for length in (1, 7, 4095, 4096):
        with segment(ns, length) as (ident, key, linux):
            for mode in (0o400, 0o600, 0o777):
                control(ns, ident, SET, mode=mode, linux=linux)
                for cmd, offset in itertools.product((STAT, INDEX, ANY), (0, 3, 3984)):
                    control(ns, ident, cmd, BASE + offset, linux=linux)
            for cmd in (SET, STAT, INDEX, ANY):
                control(ns, ident, cmd, 0, linux=linux)
            control(ns, ident, SET, mode=0, linux=linux)
            control(ns, ident, ANY, linux=linux)
    with segment(ns, 37, named=True) as (ident, key, linux):
        for size, flags in itertools.product(
                (0, 1, 37, 38, 4096), (0, 2, 4, 0o100, 0o600, CREATE, EXCL, EXCL | CREATE)):
            get(ns, key, size, flags, linux=linux)
        control(ns, ident, STAT, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    key = 0x80000019
    queue.configure(code, page, 3, 0o200, 0)
    page[201:201 + SIZE] = record(0, 0o600, 4095, key)
    page[401:401 + SIZE] = record(0, 0o200, 4095, key)
    page[3984:3984 + SIZE] = record(1, 0o600, 1, 0)
    calls = [
        (GET, (0, 0, 0), -22), (GET, (key, 1, 0), -2),
        (GET | TAG, (TAG | key, 4095, TAG | CREATE | 0o600), 0),
        (GET, (key, 0, 0o004), 0), (GET, (key, 4096, 0), -22),
        (GET, (key, 4096, CREATE | EXCL), -17), (GET, (0, 1, 0), -28),
        (CTL | TAG, (TAG, TAG | STAT, BASE + 201), 0),
        (CTL, (0, SET, BASE + 3), 0), (GET, (key, 0, 0o400), -13),
        (CTL, (0, STAT, 0), -13), (CTL, (32768, ANY, BASE + 401), 0),
        (CTL, (0, REMOVE, 0), 0), (GET, (key, 1, 0), -2),
        (GET, (0, 4097, 0o600), -22), (GET, (0, 1, 0o600), 1),
        (CTL, (1, INDEX, BASE + 3985), -14), (CTL, (1, INDEX, BASE + 3984), 1),
        (CTL, (0, REMOVE, 0), -22), (CTL, (1, REMOVE, 0), 0),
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
    (output / "shm_segment-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

