#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify memfd write and future-write seals across the RAM writer paths."""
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
import test_disk_init_metadata_ops as metadata
import test_disk_init_memfd_shrink as shrink
import test_disk_init_memfd as memfd
from test_disk_init_credential_guest import check
from build_disk_init_memfd_write import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GRAPH = create.GRAPH
ADD, GET = memfd.ADD, memfd.GET
WRITE, FUTURE = 8, 16
MODES = (WRITE, FUTURE, WRITE | FUTURE)
DATA, VECTOR, SRC, DST = BASE + 11, BASE + 117, BASE + 171, BASE + 180


def abi_checks(output, directory=None, metadata_object=None):
    inner = dict(metadata.INNER, file_fd=([7, 1], 1, 10, 3))
    return metadata.abi_checks(output, directory, metadata_object, inner=inner, route=True,
                               seal_guard=True)


def fixture(ns, inode, seals):
    shrink.fixture(ns, inode, b"preserve")
    struct.pack_into("<4Q", ns.ctx, GRAPH + 32, 1, 2, 1, 0)
    struct.pack_into("<2Q", ns.ctx, GRAPH + 272, 1, 0)
    struct.pack_into("<6Q", ns.ctx, GRAPH + 432, 1, 3 - inode, 0, 1, 0, 1)
    memfd.seal(ns, ADD, seals, 0, fd=7, inode=inode, marker=seals + 1)
    memfd.seal(ns, GET, MASK, seals)


def requests(fd):
    return (
        (1, (fd, DATA, 3)),
        (18, (fd, DATA, 3, 2)),
        (20, (fd, VECTOR, 2)),
        (20, (fd, VECTOR, TAG | 2)),
        (296, (fd, VECTOR, 2, 2, 0)),
        (296, (fd, VECTOR, TAG | 2, 2, 0)),
        (328, (fd, VECTOR, 2, 2, 0, 0)),
        (328, (fd, VECTOR, TAG | 2, 2, 0, 0)),
        (328, (fd, VECTOR, 2, MASK, 0, 0)),
        (40, (fd, 1, 0, 3)),
        (40, (fd, 1, SRC, 3)),
        (326, (1, 0, fd, 0, 3, 0)),
        (326, (1, SRC, fd, DST, 3, 0)),
        (285, (fd, 3, 1, 3)),
        (285, (fd, 16, 1, 3)),
        (285, (fd, 17, 1, 3)),
    )


def page(address=BASE):
    result = bytearray(frames.PAGE)
    result[11:14] = b"abc"
    struct.pack_into("<4Q", result, 117, address + 11, 0, address + 11, 3)
    struct.pack_into("<Q", result, 171, 1)
    struct.pack_into("<Q", result, 180, 2)
    return result


def verify(ns, nr, args, rc, user=None):
    if user is None:
        user = page()
    frame = frames.registers(TAG | nr, args[:3])
    for i, arg in zip((5, 7, 6), args[3:]):
        frame[i] = arg
    frame[9] |= TAG
    if nr == 326:
        frame[11] |= TAG
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(user), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "write seal frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), user, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} {args!r} expected {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for inode, protection, previous in itertools.product((1, 2), MODES, range(4)):
        flags = protection | previous
        fixture(ns, inode, flags)
        for fd in (0, 7):
            for nr, args in requests(fd):
                verify(ns, nr, args, -95 if nr == 285 and args[1] != 3 else -1)
        locked = flags & 1
        memfd.seal(ns, ADD, WRITE, -1 if locked else 0, inode=inode,
                   marker=(flags if locked else flags | WRITE) + 1)
        shrink.truncate(ns, 0, 3, -1 if flags & 2 else 0, inode)
        shrink.truncate(ns, 7, 19, 0, inode)
    fixture(ns, 2, FUTURE)
    for off in range(0, 4081, 5):
        data = bytearray(frames.PAGE)
        struct.pack_into("<2Q", data, off, DATA, 3)
        verify(ns, 20, (7, BASE + off, 1), -1, data)
    for length in (1, 2, 15, 16, 31, 32, 255, 256):
        data = bytearray(4096)
        struct.pack_into("<2Q", data, 16 * (length - 1), DATA, 1)
        verify(ns, 296, (0, BASE, length, 0, 0), -1, data)
    for pointer, count in ((0, 1), (BASE + 4090, 4), (BASE, 1024), (BASE + 4096, 1)):
        verify(ns, 20, (7, pointer, count), -1)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    for inode, protection, previous in itertools.product((1, 2), MODES, range(4)):
        flags = protection | previous
        fixture(ns, inode, flags)
        output = os.memfd_create("sealed", os.MFD_ALLOW_SEALING)
        source = os.memfd_create("source", 0)
        table = {0: output, 7: os.dup(output), 1: source}
        try:
            os.pwrite(output, b"preserve", 0)
            os.pwrite(source, b"readable", 0)
            require(linux.syscall(72, table[7], ADD, flags) == 0 and
                    linux.syscall(72, output, GET, 0) == flags, "Linux write seal admission")
            for fd in (0, 7):
                for nr, args in requests(fd):
                    data = C.create_string_buffer(4096)
                    address = C.addressof(data)
                    data.raw = bytes(page(address))
                    actual = list(args)
                    actual[0] = table[args[0]]
                    if nr == 40:
                        actual[1] = source
                    if nr == 326:
                        actual[2] = table[args[2]]
                    for i, arg in enumerate(args):
                        if BASE <= arg < BASE + 4096:
                            actual[i] = address + arg - BASE
                    rc = linux.syscall(nr, *(C.c_ulong(x) for x in actual))
                    result = -C.get_errno() if rc == -1 else rc
                    require(result == (-95 if nr == 285 and args[1] != 3 else -1),
                            f"Linux sealed write {nr} {args!r} returned {result}")
                    require(data.raw == bytes(page(address)) and
                            os.pread(output, 4096, 0) == b"preserve" and
                            os.lseek(output, 0, os.SEEK_CUR) == os.lseek(source, 0, os.SEEK_CUR) == 0,
                            "Linux denied write side effects")
                    verify(ns, nr, args, result)
        finally:
            for fd in table.values():
                os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"."),
                      (32, b""), (40, b"abc")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, name, data = BASE, BASE + 8, BASE + 16, BASE + 40
    for off, value in ((117, data), (125, 0), (133, data), (141, 3), (171, 1), (180, 2)):
        struct.pack_into("<Q", page, off, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    calls = [
        (2, (a, 0, 0), 0),
        (87, (b,), 0),
        (319, (name, 2), 1),
        (32, (1,), 2),
        (1, (1, data, 3), 3),
        (72, (2, ADD, FUTURE), 0),
        (72, (1, GET, 0), FUTURE),
        (1, (2, data, 0), 0),
        (20, (2, VECTOR, 1), 0),
        (1 | TAG, (2 | TAG, data, 3), -1),
        (18, (1, data, 3, 0), -1),
        (20, (1, VECTOR, TAG | 2), -1),
        (296, (2, VECTOR, 2, 0, 0), -1),
        (328, (1, VECTOR, 2, MASK, 0, 0), -1),
        (40, (2, 0, SRC, 3), -1),
        (326, (0, SRC, 1, DST, 3, 0), -1),
        (285, (2, 3, 1, 1), -1),
        (285, (1, 16, 1, 1), -95),
        (8, (2, 0, 1), 3),
        (8, (0, 0, 1), 0),
        (17, (1, BASE + 200, 8, 0), 3),
        (77, (1, 6), 0),
        (77, (2, 2), 0),
        (72, (1, ADD, WRITE | 2), 0),
        (72, (2, GET, 0), WRITE | FUTURE | 2),
        (3, (1,), 0),
        (1, (2, data, 3), -1),
        (77, (2, 0), -1),
        (17, (2, BASE + 210, 8, 0), 2),
        (3, (2,), 0),
        (319, (name, 2), 1),
        (72, (1, GET, 0), 0),
        (1, (1, data, 3), 3),
        (72, (1, ADD, WRITE), 0),
        (18, (1, data, 1, 0), -1),
        (17, (1, BASE + 220, 8, 0), 3),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[200:203] = page[220:223] = b"abc"
    page[210:212] = b"ab"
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
    (output / "memfd-write-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
