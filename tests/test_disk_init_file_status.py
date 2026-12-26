#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare status flags through fcntl, ioctl and real file I/O."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import fcntl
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
import test_disk_init_ofd_locks as ofd
import test_disk_init_flock as flock
from test_disk_init_credential_guest import check
from build_disk_init_file_status import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET, FIONBIO = 3, 4, 0x5421
FLAGS, APPEND, NONBLOCK = 122160, 1024, 2048
abi_checks = ofd.abi_checks


def fixture(ns, **options):
    ofd.fixture(ns, **options)
    ns.ctx[FLAGS - 8:FLAGS + 72] = b"previous" + bytes(64) + b"adjacent"


def verify(ns, fd, cmd, rc=0, *, arg=0, pos=115, pointer=None, stored=None):
    page = bytearray(frames.PAGE)
    value = BASE + pos if cmd == FIONBIO else TAG | (arg & 0xffffffff)
    if pointer is not None:
        value = pointer
    if cmd == FIONBIO and 0 <= pos <= 4092:
        struct.pack_into("<I", page, pos, arg & 0xffffffff)
    nr = 16 if cmd == FIONBIO else 72
    frame = frames.registers(TAG | nr, (TAG | fd, TAG | cmd, value))
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "status frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0 and cmd in (SET, FIONBIO):
        desc, = struct.unpack_from("<Q", ctx, flock.GRAPH + 8 + 32 * fd)
        field = FLAGS + (desc - 1) * 8
        extra = NONBLOCK if arg & 0xffffffff else 0
        if cmd == SET:
            extra = arg & NONBLOCK
            ofd_at = flock.GRAPH + 384 + 48 * (desc - 1)
            generation, = struct.unpack_from("<Q", ctx, ofd_at)
            old, = struct.unpack_from("<Q", ctx, ofd_at + 32)
            if old != arg & APPEND:
                struct.pack_into("<Q", ctx, ofd_at + 32, arg & APPEND)
                struct.pack_into("<Q", ctx, ofd_at, generation + 1)
        struct.pack_into("<Q", ctx, field, extra if stored is None else stored)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{fd} {cmd} {arg} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1



def host_checks(library):
    ns = create.sx.namespace(library)
    for same, shared in ((False, False), (True, False), (True, True)):
        for mode in (1, 2, 3):
            fixture(ns, same=same, shared=shared, imode=mode, omode=mode)
            opened = 0x8000 | (mode - 1)
            for flags, value in itertools.product((0, APPEND, NONBLOCK, APPEND | NONBLOCK,
                                                    0x80000 | NONBLOCK, 0x8003 | APPEND),
                                                   (0, 1, 0x100, 0x10000, 0x1000000, -1)):
                verify(ns, 0, SET, arg=flags)
                verify(ns, 7, GET, opened | (flags & (APPEND | NONBLOCK)))
                verify(ns, 7, FIONBIO, arg=value)
                actual = opened | (flags & APPEND) | (NONBLOCK if value else 0)
                verify(ns, 0, GET, actual)
                verify(ns, 1, GET, actual if shared else opened)
                verify(ns, 0, SET, -95, arg=0x4000 | NONBLOCK)
                verify(ns, 7, GET, actual)
    fixture(ns)
    for pos in range(0, 4096, 3):
        verify(ns, 7, FIONBIO, -14 if pos > 4092 else 0, arg=pos & 1, pos=pos)
    for address in (MASK, BASE - 1, BASE + 4093, 0):
        verify(ns, 0, FIONBIO, -14, pointer=address)
    for fd, cmd in itertools.product((6, 8, MASK), (GET, SET, FIONBIO)):
        verify(ns, fd, cmd, -9, pointer=MASK)
    fixture(ns, igen=MASK)
    verify(ns, 7, SET, arg=NONBLOCK)
    verify(ns, 0, SET, -75, arg=APPEND)
    verify(ns, 0, GET, 0x8802)
    verify(ns, 7, FIONBIO, arg=0)
    verify(ns, 0, GET, 0x8002)
    ns.ctx[FLAGS + 8] = 1
    for cmd in (GET, SET, FIONBIO):
        verify(ns, 0, cmd, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    with tempfile.TemporaryDirectory() as root:
        name = os.path.join(root, "file")
        for access in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR):
            fixture(ns, imode=access + 1, omode=access + 1)
            first = os.open(name, os.O_CREAT | access, 0o600)
            fds = {0: first, 7: os.dup(first), 1: os.open(name, access)}
            try:
                for flags, value in itertools.product((0, APPEND, NONBLOCK, APPEND | NONBLOCK,
                                                        os.O_CLOEXEC | NONBLOCK),
                                                       (0, 1, -1, 256, 65536, 1 << 24)):
                    require(fcntl.fcntl(first, SET, flags) == 0, "Linux F_SETFL")
                    verify(ns, 0, SET, arg=flags)
                    verify(ns, 7, GET, fcntl.fcntl(fds[7], GET))
                    encoded = struct.pack("<i", value)
                    require(fcntl.ioctl(fds[7], FIONBIO, encoded) == encoded, "Linux FIONBIO")
                    verify(ns, 7, FIONBIO, arg=value)
                    for fd in (0, 1, 7):
                        verify(ns, fd, GET, fcntl.fcntl(fds[fd], GET))
            finally:
                for fd in fds.values():
                    os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"."), (24, b"XYZ")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    for at, number in ((101, 256), (109, 0), (4088, 1 << 56)):
        struct.pack_into("<Q", page, at, number)
        code.extend([f"movabs ${number:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
    calls = [
        (2, (BASE, 2, 0), 0),
        (2, (BASE, 0, 0), 1),
        (32, (0,), 2),
        (16 | TAG, (2 | TAG, FIONBIO | TAG, BASE + 101), 0),
        (72, (0, GET, 0), 0x8802),
        (72, (1, GET, 0), 0x8000),
        (1, (0, BASE + 24, 3), 3),
        (8, (2, 0, 1), 3),
        (17, (1, BASE + 151, 3, 0), 3),
        (72 | TAG, (TAG, SET | TAG, APPEND | NONBLOCK | TAG), 0),
        (16, (0, FIONBIO, BASE + 109), 0),
        (72, (2, GET, 0), 0x8402),
        (16, (2, FIONBIO, BASE + 4092), 0),
        (72, (0, GET, 0), 0x8c02),
        (16, (2, FIONBIO, BASE + 4093), -14),
        (72, (0, GET, 0), 0x8c02),
        (8, (2, 0, 0), 0),
        (1, (0, BASE + 24, 3), 3),
        (8, (2, 0, 1), 225),
        (17, (1, BASE + 161, 3, 222), 3),
        (72, (0, SET, 0x4000), -95),
        (72, (2, GET, 0), 0x8c02),
        (3, (0,), 0),
        (72, (2, GET, 0), 0x8c02),
        (33, (1, 2), 2),
        (2, (BASE, 2, 0), 0),
        (72, (0, GET, 0), 0x8002),
        (16, (7, FIONBIO, 0), -9),
        (87, (BASE + 8,), 0),
        (2, (BASE + 16, os.O_TMPFILE | 2, 0o600), 3),
        (72, (3, SET, NONBLOCK), 0),
        (72, (3, GET, 0), os.O_TMPFILE | 0x8802),
        (436, (0, MASK, 0), 0),
        (2, (BASE, 0, 0), 0),
        (72, (0, GET, 0), 0x8000),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[151:154] = page[161:164] = b"XYZ"
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
    result["host"] = host_checks(library)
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
    (output / "file-status-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
