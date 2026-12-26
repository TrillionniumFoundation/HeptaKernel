#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check descriptor owner and signal settings and inode write life hints."""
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
from build_disk_init_fcntl_owner import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SETOWN, GETOWN, SETSIG, GETSIG = 8, 9, 10, 11
SETEX, GETEX, UIDS, GETHINT, SETHINT = 15, 16, 17, 1035, 1036
OWNERS, HINTS = 122000, 122128
abi_checks = ofd.abi_checks


def extended(kind, pid):
    return ((pid & 0xffffffff) << 32) | kind


def verify(ns, fd, cmd, rc=0, *, arg=0, pos=115, pointer=None, stored=None, out=None):
    page = bytearray(frames.PAGE)
    scalar = cmd <= GETSIG
    value = TAG | (arg & 0xffffffff) if scalar else BASE + pos
    if pointer is not None:
        value = pointer
    if not scalar and 0 <= pos <= 4088:
        struct.pack_into("<Q", page, pos, arg & MASK)
    frame = frames.registers(TAG | 72, (TAG | fd, TAG | cmd, value))
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "fcntl frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if stored is not None:
        desc, = struct.unpack_from("<Q", ctx, flock.GRAPH + 8 + 32 * fd)
        inode, = struct.unpack_from("<Q", ctx, flock.GRAPH + 392 + 48 * (desc - 1))
        word = (HINTS + 8 * (inode - 1) if cmd == SETHINT else
                OWNERS + 16 * (desc - 1) + 8 * (cmd == SETSIG))
        struct.pack_into("<Q", ctx, word, stored)
    if cmd == UIDS and rc in (0, -14):
        for i in (0, 4):
            target = value + i - BASE
            if 0 <= target <= 4092:
                struct.pack_into("<I", page, target, 0)
    if out is not None:
        struct.pack_into("<Q", page, pos, out)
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
    ns.ctx[OWNERS - 8:HINTS + 24] = b"previous" + bytes(144) + b"adjacent"
    for same, shared in ((False, False), (True, False), (True, True)):
        ofd.fixture(ns, same=same, shared=shared)
        ns.ctx[OWNERS:HINTS + 16] = bytes(144)
        for i in range(66):
            verify(ns, 0, SETSIG, -22 if i > 64 else 0, arg=i, stored=i if i <= 64 else None)
            verify(ns, 7, GETSIG, min(64, i))
            verify(ns, 1, GETSIG, min(64, i) if shared else 0)
        for kind, pid in itertools.product(range(4), (-1, 0, 1, 2)):
            rc = -22 if kind == 3 else (0 if pid in (0, 1) else -3)
            word = extended(kind, pid)
            verify(ns, 1, SETEX, rc, arg=word, stored=None if rc else word)
            if not rc:
                verify(ns, 5, GETEX, out=word)
                verify(ns, 1, GETOWN, -pid if kind == 2 else pid)
                verify(ns, 7, GETEX, out=word if shared else 0)
        for arg, rc, kind in ((0, 0, 1), (1, 0, 1), (-1, 0, 2), (-2, -3, 2),
                              (2, -3, 1), (1 << 31, -22, 1)):
            word = extended(kind, abs(arg))
            verify(ns, 7, SETOWN, rc, arg=arg, stored=None if rc else word)
            if not rc:
                verify(ns, 0, GETEX, out=word)
                verify(ns, 7, GETOWN, arg)
        for hint in (*range(7), 1 << 32, MASK):
            verify(ns, 0, SETHINT, 0 if hint <= 5 else -22, arg=hint,
                   stored=hint if hint <= 5 else None)
            verify(ns, 7, GETHINT, out=min(hint, 5))
            verify(ns, 5, GETHINT, out=min(hint, 5) if same else 0)
        for cmd in (SETOWN, GETOWN, SETSIG, GETSIG, SETEX, GETEX, UIDS, GETHINT, SETHINT):
            for fd in (2, 8, MASK):
                verify(ns, fd, cmd, -9, pointer=MASK)
    for pos in range(0, 4096, 5):
        for cmd in (GETEX, UIDS, GETHINT):
            good = pos <= 4088
            data = 5 if cmd == GETHINT else extended(2, 1)
            verify(ns, 0, cmd, 0 if good else -14, pos=pos,
                   out=data if good and cmd != UIDS else None)
    for cmd in (GETEX, SETEX, UIDS, GETHINT, SETHINT):
        for delta in (-8, -4, -3, -1, 4089, 4092, 4095, 4096):
            verify(ns, 0, cmd, -14, pos=delta)
        verify(ns, 0, cmd, -14, pointer=MASK)
    for index, cmd in ((OWNERS + 16, GETEX), (OWNERS + 24, GETSIG), (HINTS, GETHINT)):
        ns.ctx[index] ^= 255
        verify(ns, 0, cmd, -5)
        ns.ctx[index] ^= 255
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    ofd.fixture(ns, same=True, imode=3, omode=3)
    with tempfile.TemporaryDirectory() as root:
        name = os.path.join(root, "owner")
        first = os.open(name, os.O_CREAT | os.O_RDWR, 0o600)
        fds = {0: first, 7: os.dup(first), 1: os.open(name, os.O_RDWR)}
        try:
            for value in (*range(67), -1):
                try:
                    rc = fcntl.fcntl(first, SETSIG, value)
                except OSError as error:
                    rc = -error.errno
                verify(ns, 0, SETSIG, rc, arg=value, stored=None if rc else value)
                for fd in (7, 1):
                    verify(ns, fd, GETSIG, fcntl.fcntl(fds[fd], GETSIG))
            for kind, host_pid in ((0, os.getpid()), (1, os.getpid()), (2, os.getpgrp())):
                for target in (0, host_pid):
                    word = extended(kind, int(target != 0))
                    raw = struct.pack("<ii", kind, target)
                    require(fcntl.fcntl(first, SETEX, raw) == raw, "Linux SETOWN_EX")
                    verify(ns, 0, SETEX, arg=word, stored=word)
                    require(fcntl.fcntl(fds[7], GETEX, bytes(8)) == raw, "Linux GETOWN_EX")
                    verify(ns, 7, GETEX, out=word)
                    require(fcntl.fcntl(fds[1], GETEX, bytes(8)) == bytes(8), "Linux separate owner")
                    verify(ns, 1, GETEX, out=0)
            for pid in (os.getpid(), 0):
                require(fcntl.fcntl(first, SETOWN, pid) == 0, "Linux owner")
                who = int(pid != 0)
                verify(ns, 0, SETOWN, arg=who, stored=extended(1, who))
                require(fcntl.fcntl(fds[7], GETOWN) == pid, "Linux owner alias")
                verify(ns, 7, GETOWN, who)
                uids = struct.unpack("<II", fcntl.fcntl(first, UIDS, bytes(8)))
                require(uids == (os.getuid(), os.geteuid()), "Linux owner credentials")
                verify(ns, 0, UIDS)
            for hint in (*range(32), 1 << 32, MASK):
                raw = struct.pack("<Q", hint)
                try:
                    result = fcntl.fcntl(first, SETHINT, raw)
                    require(raw == result, "Linux hint input changed")
                    rc = 0
                except OSError as error:
                    rc = -error.errno
                verify(ns, 0, SETHINT, rc, arg=hint, stored=None if rc else hint)
                for fd in (1, 7):
                    word, = struct.unpack("<Q", fcntl.fcntl(fds[fd], GETHINT, bytes(8)))
                    verify(ns, fd, GETHINT, out=word)
        finally:
            for fd in fds.values():
                os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    for offset, value in ((101, extended(0, 1)), (111, extended(2, 1)),
                          (121, extended(1, 2)), (131, 5), (141, 6)):
        struct.pack_into("<Q", page, offset, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + offset:#x}"])
    calls = [
        (2, (BASE, 2, 0), 0),
        (2, (BASE, 0, 0), 1),
        (32, (0,), 2),
        (72, (0, SETEX, BASE + 101), 0),
        (72, (2, GETOWN, 0), 1),
        (72, (1, GETOWN, 0), 0),
        (72 | TAG, (2 | TAG, SETSIG | TAG, 64 | TAG), 0),
        (72, (0, GETSIG, 0), 64),
        (72, (1, GETSIG, 0), 0),
        (72, (0, SETSIG, 65), -22),
        (72, (2, UIDS, BASE + 171), 0),
        (72, (1, SETEX, BASE + 111), 0),
        (72, (1, GETOWN, 0), -1),
        (72, (1, GETEX, BASE + 181), 0),
        (72, (1, SETEX, BASE + 121), -3),
        (72, (1, SETOWN, 1), 0),
        (72, (1, GETEX, BASE + 191), 0),
        (72, (2, SETHINT, BASE + 131), 0),
        (72, (1, GETHINT, BASE + 201), 0),
        (72, (0, SETHINT, BASE + 141), -22),
        (3, (0,), 0),
        (72, (2, GETSIG, 0), 64),
        (33, (1, 2), 2),
        (2, (BASE, 2, 0), 0),
        (72, (0, GETOWN, 0), 0),
        (72, (0, GETSIG, 0), 0),
        (72, (0, GETHINT, BASE + 211), 0),
        (87, (BASE,), 0),
        (72, (2, GETHINT, BASE + 221), 0),
        (436, (0, MASK, 0), 0),
        (2, (BASE, 0o102, 0o600), 0),
        (72, (0, GETHINT, BASE + 231), 0),
        (72, (0, GETEX, BASE + 241), 0),
        (72, (0, UIDS, BASE + 4092), -14),
        (72, (7, GETOWN, 0), -9),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for offset, value in ((171, 0), (181, extended(2, 1)), (191, extended(1, 1)),
                          (201, 5), (211, 5), (221, 5), (231, 0), (241, 0)):
        struct.pack_into("<Q", page, offset, value)
    page[4092:] = bytes(4)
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
    (output / "fcntl-owner-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
