#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare x86-64 IPC_STAT, SEM_STAT, SEM_STAT_ANY and IPC_SET."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_accounting_ops as tasks
import test_disk_init_semaphore as sem
import test_disk_init_sem_undo as parent
from test_disk_init_credential_guest import check
from build_disk_init_sem_metadata import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SET, STAT, INDEX, ANY = 1, 2, 18, 20
COMMAND_SET = (SET, STAT, INDEX, ANY)
SIZE = 104
DIRECT, LOCAL, OPTIONS, COMMANDS = parent.DIRECT, parent.LOCAL, parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def record(ident, mode):
    result = bytearray(SIZE)
    struct.pack_into("<IH", result, 20, mode & 511, ident >> 15)
    struct.pack_into("<Q", result, 80, 1)
    return result


def apply(ctx, page, first, cmd, arg):
    ident, mode, value, pid = sem.state(ctx)
    if not sem.valid(ident, mode, value, pid):
        return -5
    if first >= 1 << 31:
        return -22
    mapped = BASE <= arg <= BASE + 4096 - SIZE
    if cmd == SET and not mapped:
        return -14
    indexed = cmd in (INDEX, ANY)
    if not mode or (ident ^ first) & (32767 if indexed else sem.LOW):
        return -22
    at = arg - BASE
    if cmd == SET:
        uid, gid = struct.unpack_from("<II", page, at + 4)
        if sem.LOW in (uid, gid):
            return -22
        if uid or gid:
            return -95
        new, = struct.unpack_from("<I", page, at + 20)
        sem.update(ctx, ident, 512 | (new & 511), value, pid)
        return 0
    if cmd != ANY and not mode & 0o400:
        return -13
    if not mapped:
        return -14
    page[at:at + SIZE] = record(ident, mode)
    return ident if indexed else 0


def verify(ns, first, cmd, arg=BASE + 3, *, owner=(0, 0), new=0o600, linux=None):
    page = bytearray(frames.PAGE)
    at = arg - BASE
    mapped = 0 <= at <= 4096 - SIZE
    if cmd == SET and mapped:
        struct.pack_into("<II", page, at + 4, *owner)
        struct.pack_into("<I", page, at + 20, new)
    ctx, expected = bytearray(ns.ctx), page.copy()
    rc = apply(ctx, expected, first, cmd, arg)
    args = TAG | first, MASK, TAG | cmd, arg
    if linux:
        libc, real = linux
        require(first == sem.state(ctx)[0] and (mapped or arg == 0), "Linux request")
        host = page.copy()
        if cmd == SET and mapped:
            require(owner == (0, 0), "Linux same owner only")
            struct.pack_into("<II", host, at + 4, os.geteuid(), os.getegid())
        data = C.create_string_buffer(bytes(host), len(host))
        ptr = C.addressof(data) + at if mapped else 0
        got = sem.syscall(libc, sem.CTL, TAG | real, MASK, TAG | cmd, ptr)
        if cmd in (INDEX, ANY) and got == real:
            got = first
        require(got == rc, f"Linux metadata {args} got {got} expected {rc}")
        actual = bytearray(data.raw)
        if cmd == SET or rc < 0:
            require(actual == host, "Linux mutated input")
        else:
            ids = struct.unpack_from("<4I", actual, at + 4)
            require(ids == (os.geteuid(), os.getegid()) * 2, "Linux owner")
            seq, = struct.unpack_from("<H", actual, at + 24)
            require(seq in (real >> 15, real >> 24), "Linux sequence")
            changed, = struct.unpack_from("<q", actual, at + 64)
            require(changed > 0, "Linux change time")
            actual[at + 4:at + 20] = bytes(16)
            struct.pack_into("<H", actual, at + 24, first >> 15)
            struct.pack_into("<q", actual, at + 64, 0)
            require(actual == expected, "Linux metadata payload")
    sem.frame_check(ns, sem.CTL, args, page, expected, ctx, rc)


def host_checks(path):
    ns = parent.fixture(path)
    parent.save(ns.ctx, -3)
    for ident, cmd, offset in itertools.product(
            (0, 99, 32767, 32768, 65537, 0x7fffffff), COMMAND_SET,
            (0, 1, 126, 3992, 3993, 4096)):
        for first in (ident, ident & 32767, ident ^ 1, ident ^ 32768, sem.LOW):
            sem.update(ns.ctx, ident, 0o1600, 17, 1)
            verify(ns, first, cmd, BASE + offset, new=0xdeadbeef)
    sem.update(ns.ctx, 9, 0o1600, 17, 1)
    for mode in range(512):
        verify(ns, 9, SET, new=mode | 0xfffffe00)
        for cmd in (STAT, INDEX, ANY):
            verify(ns, 9, cmd)
        sem.verify(ns, sem.CTL, 9, 0, sem.VALUE)
    for owner in itertools.product((0, 1, 65536, sem.LOW), repeat=2):
        verify(ns, 9, SET, owner=owner)
    for at in range(4097):
        verify(ns, 9, ANY, BASE + at)
        verify(ns, 9, SET, BASE + at, new=at)
    for raw, cmd, arg in itertools.product(
            ((1, 0, 0, 0), (1, 17, 1, 1), (1, 512, 32768, 1), (1, 512, 1, 0)),
            COMMAND_SET, (0, BASE, MASK)):
        sem.update(ns.ctx, *raw)
        verify(ns, 1, cmd, arg)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = parent.fixture(path)
    with sem.private_set(ns) as (ident, linux):
        sem.verify(ns, sem.CTL, ident, 0, sem.SET, 7, linux=linux)
        for mode, offset in itertools.product((0o400, 0o600, 0o777, 0xffffffa5), (0, 3, 3992)):
            verify(ns, ident, SET, BASE + offset, new=mode, linux=linux)
            for cmd in (STAT, INDEX, ANY):
                verify(ns, ident, cmd, BASE + offset, linux=linux)
            sem.verify(ns, sem.CTL, ident, 0, sem.VALUE, linux=linux)
        for cmd in COMMAND_SET:
            verify(ns, ident, cmd, 0, linux=linux)
        verify(ns, ident, SET, new=0, linux=linux)
        verify(ns, ident, ANY, linux=linux)
        verify(ns, ident, SET, new=0o600, linux=linux)
        sem.verify(ns, sem.CTL, ident, 0, sem.VALUE, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for offset, mode in ((3, 0o400), (120, 0o200), (240, 0xfffffff0)):
        code.extend([f"movq $0, {BASE + offset + 4:#x}",
                     f"movl ${mode:#x}, {BASE + offset + 20:#x}"])
        struct.pack_into("<Q", page, offset + 4, 0)
        struct.pack_into("<I", page, offset + 20, mode)
    for offset, ident, mode in ((401, 0, 0o600), (601, 0, 0o400), (801, 0, 0o200),
                                (1001, 0, 0o760), (3992, 1, 0o600)):
        page[offset:offset + SIZE] = record(ident, mode)
    read = (0, 0, sem.VALUE, 0)
    calls = [
        (sem.CTL, (0, 1, SET, 0), -14), (sem.CTL, (0, 1, STAT, 0), -22),
        (sem.GET, (0, 1, 0o600), 0), (sem.CTL, (0, 0, sem.SET, 13), 0),
        (sem.CTL | TAG, (TAG, MASK, TAG | STAT, BASE + 401), 0),
        (sem.CTL, (0, 0, SET, BASE + 3), 0),
        (sem.CTL, (0, 0, sem.SET, 30), -13), (sem.CTL, read, 13),
        (sem.CTL, (32768, 7, INDEX, BASE + 601), 0),
        (sem.CTL, (0, 1, SET, BASE + 120), 0),
        (sem.CTL, (0, 1, STAT, 0), -13), (sem.CTL, read, -13),
        (sem.CTL, (0, 0, ANY, BASE + 801), 0),
        (sem.CTL, (0, 0, sem.SET, 29), 0),
        (sem.CTL, (0, 0, SET, BASE + 240), 0),
        (sem.CTL, (0, 0, SET, BASE + 3993), -14),
        (sem.CTL, (0, 0, STAT, BASE + 1001), 0), (sem.CTL, read, 29),
        (sem.CTL, (0, 0, sem.REMOVE, 0), 0), (sem.GET, (0, 1, 0o600), 1),
        (sem.CTL, (0, 0, ANY, BASE + 401), -22),
        (sem.CTL, (1, 7, INDEX, BASE + 3992), 1),
        (sem.CTL, (1, 0, sem.REMOVE, 0), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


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
    (output / "sem_metadata-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

