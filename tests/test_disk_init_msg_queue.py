#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise private message queue permissions, sizes, IDs and lifetime."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes as C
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
import test_disk_init_sem_info as parent
from test_disk_init_credential_guest import check
from build_disk_init_msg_queue import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, CTL = 68, 71
REMOVE, SET, STAT, INDEX, ANY = 0, 1, 2, 11, 13
HEADER, TYPE, HEAD, TAIL = 122304, 119608, 122368, 122392
SIZE, LIMIT, LOW = 120, 16, sem.LOW
DIRECT = {*parent.DIRECT, GET, CTL}
LOCAL = {*parent.LOCAL, GET, CTL}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def fixture(path):
    ns = sem.fixture(path)
    for at, size in ((HEADER, 16), (TYPE, 8), (HEAD, 8), (TAIL, 8)):
        ns.ctx[at - 1:at + size + 1] = b"L" + bytes(size) + b"R"
    return ns


def state(ctx):
    return struct.unpack_from("<II4BI", ctx, HEADER)


def update(ctx, ident, mode, capacity=LIMIT, stored=0, sent=0, read=0, key=0):
    struct.pack_into("<II4BI", ctx, HEADER, ident, mode, capacity, stored, sent, read, key)


def clear(ctx):
    for at in (TYPE, HEAD, TAIL):
        ctx[at:at + 8] = bytes(8)


def valid(ctx):
    ident, mode, capacity, stored, sent, read, key = state(ctx)
    kind, = struct.unpack_from("<Q", ctx, TYPE)
    if not mode:
        return ident <= 1 << 31 and not (capacity or stored or sent or read or key or kind)
    return (ident < 1 << 31 and 512 <= mode <= 1023 and capacity <= LIMIT and stored <= LIMIT + 1
            and read <= sent <= 1 and ((stored == kind == 0) or
                                        (stored > 0 and sent == 1 and 0 < kind < 1 << 63)))


def record(ident, mode, capacity=LIMIT, stored=0, sent=0, read=0, key=0):
    result = bytearray(SIZE)
    struct.pack_into("<I", result, 0, key)
    struct.pack_into("<IH", result, 20, mode & 511, ident >> 15)
    struct.pack_into("<3QII", result, 72, max(0, stored - 1), int(bool(stored)),
                     capacity, sent, read)
    return result


def apply(ctx, page, nr, first, cmd, arg):
    ident, mode, capacity, stored, sent, read, key = state(ctx)
    if not valid(ctx):
        return -5
    if nr == GET:
        if first:
            return -95 if cmd & 512 else -2
        if mode:
            return -28
        if ident >= 1 << 31:
            return -75
        update(ctx, ident, 512 | (cmd & 511))
        return ident
    if first >= 1 << 31:
        return -22
    if cmd not in (REMOVE, SET, STAT, INDEX, ANY):
        return -95 if cmd in (3, 12) else -22
    mapped = BASE <= arg <= BASE + 4096 - SIZE
    if cmd == SET and not mapped:
        return -14
    indexed = cmd in (INDEX, ANY)
    if not mode or (ident ^ first) & (32767 if indexed else LOW):
        return -22
    if cmd == REMOVE:
        update(ctx, ident + 1, 0, 0)
        clear(ctx)
        return 0
    at = arg - BASE
    if cmd == SET:
        cap, = struct.unpack_from("<Q", page, at + 88)
        if cap > LIMIT:
            return -1
        uid, gid = struct.unpack_from("<II", page, at + 4)
        if LOW in (uid, gid):
            return -22
        if uid or gid:
            return -95
        new, = struct.unpack_from("<I", page, at + 20)
        update(ctx, ident, 512 | (new & 511), cap, stored, sent, read, key)
        return 0
    if cmd != ANY and not mode & 0o400:
        return -13
    if not mapped:
        return -14
    page[at:at + SIZE] = record(*state(ctx))
    return ident if indexed else 0


def verify(ns, nr, first, cmd, arg=BASE + 3, *, owner=(0, 0), mode=0o600, cap=LIMIT, linux=None):
    page = bytearray(frames.PAGE)
    at = arg - BASE
    mapped = 0 <= at <= 4096 - SIZE
    if nr == CTL and cmd == SET and mapped:
        struct.pack_into("<II", page, at + 4, *owner)
        struct.pack_into("<I", page, at + 20, mode)
        struct.pack_into("<Q", page, at + 88, cap)
    ctx, expected = bytearray(ns.ctx), page.copy()
    rc = apply(ctx, expected, nr, first, cmd, arg)
    args = TAG | first, TAG | cmd, arg, MASK
    if linux:
        libc, real = linux
        require(nr == CTL and first == state(ctx)[0] and (mapped or not arg), "Linux request")
        require(cmd in (SET, STAT, INDEX, ANY), "Linux metadata only")
        host = page.copy()
        if cmd == SET and mapped:
            require(owner == (0, 0) and cap <= LIMIT, "Linux same owner and small capacity")
            struct.pack_into("<II", host, at + 4, os.geteuid(), os.getegid())
        data = C.create_string_buffer(bytes(host), len(host))
        ptr = C.addressof(data) + at if mapped else 0
        got = sem.syscall(libc, CTL, TAG | real, TAG | cmd, ptr)
        if cmd in (INDEX, ANY) and got == real:
            got = first
        require(got == rc, f"Linux queue {args} got {got} expected {rc}")
        actual = bytearray(data.raw)
        if cmd == SET or rc < 0:
            require(actual == host, "Linux mutated input")
        else:
            ids = struct.unpack_from("<4I", actual, at + 4)
            require(ids == (os.geteuid(), os.getegid()) * 2, "Linux owner")
            seq, = struct.unpack_from("<H", actual, at + 24)
            require(seq in (real >> 15, real >> 24), "Linux sequence")
            dates = struct.unpack_from("<3q", actual, at + 48)
            pids = struct.unpack_from("<2I", actual, at + 96)
            for i, flag in enumerate(state(ctx)[4:6]):
                require(pids[i] == flag * os.getpid() and (dates[i] > 0) == bool(flag),
                        "Linux queue history")
                struct.pack_into("<I", actual, at + 96 + 4 * i, flag)
            require(dates[2] > 0, "Linux change time")
            actual[at + 4:at + 20] = bytes(16)
            struct.pack_into("<H", actual, at + 24, first >> 15)
            actual[at + 48:at + 72] = bytes(24)
            require(actual == expected, "Linux metadata payload")
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)
    return rc


@contextmanager
def private_queue(ns):
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    real = sem.syscall(libc, GET, 0, 0o600)
    require(real >= 0, "private Linux queue unavailable")
    try:
        ident = verify(ns, GET, 0, 0o600)
        require(ident >= 0, "guest queue allocation")
        linux = libc, real
        verify(ns, CTL, ident, SET, linux=linux)
        yield ident, linux
    finally:
        require(sem.syscall(libc, CTL, real, REMOVE, 0) == 0, "Linux queue removal")
    require(verify(ns, CTL, ident, REMOVE) == 0, "guest queue removal")


def host_checks(path, *, lookup=None):
    ns = fixture(path)
    for mode in range(512):
        ident = verify(ns, GET, 0, mode)
        verify(ns, GET, 0, mode)
        for cmd in (STAT, INDEX, ANY):
            verify(ns, CTL, ident, cmd)
        verify(ns, CTL, ident, SET, mode=511 - mode, cap=mode % 17)
        verify(ns, CTL, ident, ANY)
        verify(ns, CTL, ident, REMOVE)
        verify(ns, CTL, ident, STAT)
    for key, flags in itertools.product((1, 19, LOW), (0, 512, LOW)):
        if lookup is None:
            verify(ns, GET, key, flags)
        else:
            lookup(ns, key, flags)
    for ident, cmd, arg in itertools.product(
            (0, 32767, 32768, 0x7fffffff), (SET, STAT, ANY, INDEX, REMOVE, 7, LOW),
            (0, MASK, BASE, BASE + 3976, BASE + 3977)):
        for first in (ident, ident & 32767, ident ^ 1, ident ^ 32768, LOW):
            update(ns.ctx, ident, 0o1600)
            verify(ns, CTL, first, cmd, arg)
    update(ns.ctx, 17, 0o1600)
    for at in range(4097):
        verify(ns, CTL, 17, SET, BASE + at, mode=at, cap=at % 20)
        verify(ns, CTL, 17, ANY, BASE + at)
    for owner in itertools.product((0, 1, LOW), repeat=2):
        verify(ns, CTL, 17, SET, owner=owner)
    for fields in ((1, 0), (0, 512, 17), (1, 0o1600, 16, 1), (1, 0o1600, 1, 0, 0, 1),
                   (1 << 31, 0, 0), (LOW, 0, 0)):
        update(ns.ctx, *fields)
        verify(ns, CTL, 1, STAT)
        verify(ns, GET, 0, 0o600)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = fixture(path)
    with private_queue(ns) as (ident, linux):
        for mode, cap in itertools.product((0o400, 0o600, 0o777, 0xffffffa5), (0, 1, 7, 16)):
            verify(ns, CTL, ident, SET, mode=mode, cap=cap, linux=linux)
            for cmd, offset in itertools.product((STAT, INDEX, ANY), (0, 3, 3976)):
                verify(ns, CTL, ident, cmd, BASE + offset, linux=linux)
        for cmd in (SET, STAT, INDEX, ANY):
            verify(ns, CTL, ident, cmd, 0, linux=linux)
        verify(ns, CTL, ident, SET, mode=0, cap=7, linux=linux)
        verify(ns, CTL, ident, ANY, linux=linux)
    print(json.dumps(ns.calls))


def program(code, page, calls):
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def setup():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    return code, bytearray(frames.PAGE)


def configure(code, page, offset, mode, cap):
    code.extend([f"movq $0, {BASE + offset + 4:#x}",
                 f"movl ${mode:#x}, {BASE + offset + 20:#x}",
                 f"movq ${cap:#x}, {BASE + offset + 88:#x}"])
    struct.pack_into("<Q", page, offset + 4, 0)
    struct.pack_into("<I", page, offset + 20, mode)
    struct.pack_into("<Q", page, offset + 88, cap)


def workload():
    code, page = setup()
    configure(code, page, 3, 0o400, 7)
    configure(code, page, 183, 0o200, 0)
    configure(code, page, 303, 0o600, 17)
    for offset, ident, mode, cap in ((501, 0, 0o600, LIMIT), (701, 0, 0o400, 7),
                                     (901, 0, 0o200, 0), (3976, 1, 0o600, LIMIT)):
        page[offset:offset + SIZE] = record(ident, mode, cap)
    calls = [
        (CTL, (0, SET, 0), -14), (CTL, (0, STAT, 0), -22),
        (GET | TAG, (TAG, TAG | 0o600), 0), (GET, (0, 0), -28),
        (CTL | TAG, (TAG, TAG | STAT, BASE + 501), 0),
        (CTL, (0, SET, BASE + 3), 0), (CTL, (32768, INDEX, BASE + 701), 0),
        (CTL, (0, SET, BASE + 183), 0), (CTL, (0, STAT, 0), -13),
        (CTL, (0, SET, BASE + 303), -1), (CTL, (0, ANY, BASE + 901), 0),
        (CTL, (0, REMOVE, MASK), 0), (CTL, (0, ANY, BASE + 501), -22),
        (GET, (0, 0o600), 1), (CTL, (1, INDEX, BASE + 3977), -14),
        (CTL, (1, INDEX, BASE + 3976), 1), (CTL, (0, REMOVE, 0), -22),
        (CTL, (1, REMOVE, 0), 0), (CTL, (1, STAT, BASE + 501), -22),
    ]
    return program(code, page, calls)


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
    (output / "msg_queue-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

