#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check shrink seals, descriptor truncation and alias lifetime."""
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
import test_disk_init_metadata_route as route
import test_disk_init_memfd as memfd
from test_disk_init_credential_guest import check
from build_disk_init_memfd_shrink import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GRAPH, STATE = create.GRAPH, memfd.STATE
ADD, GET = memfd.ADD, memfd.GET
SHRINK, SEAL = 2, 1
abi_checks = route.abi_checks


def truncate(ns, fd, length, rc, inode=1):
    frame = frames.registers(TAG | 77, (TAG | fd, length & MASK, MASK))
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), frames.PAGE, bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "ftruncate frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0:
        at = GRAPH + 768 + 4112 * (inode - 1)
        epoch, old = struct.unpack_from("<2Q", ctx, at)
        if length != old:
            start, stop = sorted((length, old))
            ctx[at + 16 + start:at + 16 + stop] = bytes(stop - start)
            struct.pack_into("<2Q", ctx, at, epoch + 1, length)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), frames.PAGE, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"ftruncate {fd} {length} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def fixture(ns, inode, payload):
    memfd.prepare(ns, inode - 1)
    memfd.make(ns, 2, inode=inode)
    struct.pack_into("<4Q", ns.ctx, GRAPH + 7 * 32, 1, 1, 3, 0)
    struct.pack_into("<2Q", ns.ctx, GRAPH + 256 + 7 * 16, 1, 0)
    struct.pack_into("<Q", ns.ctx, GRAPH + 384 + 40, 2)
    truncate(ns, 0, len(payload), 0, inode)
    at = GRAPH + 784 + 4112 * (inode - 1)
    ns.ctx[at:at + len(payload)] = payload


def host_checks(library, *, grow=False, exec_seal=False):
    ns = create.sx.namespace(library)
    for inode, size in itertools.product((1, 2), (0, 1, 31, 73, 4095, 4096)):
        payload = b"z" * size
        for first, second in itertools.product(range(4), repeat=2):
            fixture(ns, inode, payload)
            memfd.seal(ns, ADD, first, 0, fd=7, inode=inode, marker=first + 1)
            locked = bool(first & SEAL)
            flags = first if locked else first | second
            memfd.seal(ns, ADD, second, -1 if locked else 0, inode=inode, marker=flags + 1)
            memfd.seal(ns, GET, MASK, flags, fd=7)
            memfd.seal(ns, ADD, 64, -22)
            if exec_seal:
                memfd.seal(ns, ADD, 0, -1 if flags & SEAL else 0)
            else:
                memfd.seal(ns, ADD, 32 if grow else 4, -1 if flags & SEAL else -95)
            old = size
            for length in (size, size - 1, 1, 0, 128, 4096, 4095, 4097, -1):
                rc = (-22 if length < 0 else -27 if length > 4096 else
                      -1 if length < old and flags & SHRINK else 0)
                truncate(ns, 7 if length & 1 else 0, length, rc, inode)
                if rc == 0:
                    old = length
            memfd.seal(ns, GET, 0, flags)
    fixture(ns, 1, b"xx")
    for fd in (2, 6, 8, 0xffffffff):
        truncate(ns, fd, 0, -9)
        truncate(ns, fd, -1, -22)
    ns.ctx[STATE] = 65 if exec_seal else 33 if grow else 5
    truncate(ns, 0, 0, -5)
    ns.ctx[STATE] = 1
    struct.pack_into("<Q", ns.ctx, GRAPH + 768, MASK)
    truncate(ns, 0, 2, 0)
    truncate(ns, 7, 3, -75)
    memfd.seal(ns, ADD, SHRINK, 0, marker=3)
    truncate(ns, 0, 1, -1)
    ns.ctx[GRAPH + 8] ^= 255
    truncate(ns, 7, 0, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    for inode, size, bits in itertools.product((1, 2), (0, 1, 8, 37, 4095, 4096), range(4)):
        payload = b"q" * size
        fixture(ns, inode, payload)
        fd = os.memfd_create("shrink", os.MFD_ALLOW_SEALING)
        alias = os.dup(fd)
        try:
            require(os.write(fd, payload) == size, "Linux initial write")
            flags = 0
            for command, value in ((ADD, bits), (GET, 0), (ADD, SHRINK), (ADD, 0), (GET, 0)):
                target = alias if command == ADD else fd
                rc = linux.syscall(72, C.c_ulong(TAG | target), C.c_ulong(TAG | command),
                                   C.c_ulong(TAG | value))
                rc = -C.get_errno() if rc == -1 else rc
                if command == ADD and rc == 0:
                    flags |= value
                memfd.seal(ns, command, value, rc, fd=7 if target == alias else 0,
                           inode=inode, marker=flags + 1)
            for length in (size, size - 1, 0, 73, 1, 4096, 4, -1):
                rc = linux.syscall(77, C.c_ulong(TAG | alias), C.c_ulong(length))
                result = -C.get_errno() if rc == -1 else rc
                truncate(ns, 7, length, result, inode)
                at = GRAPH + 768 + 4112 * (inode - 1)
                current, = struct.unpack_from("<Q", ns.ctx, at + 8)
                require(os.fstat(fd).st_size == current and
                        os.pread(fd, 4096, 0) == ns.ctx[at + 16:at + 16 + current]
                        and os.lseek(alias, 0, os.SEEK_CUR) == size,
                        "Linux sealed file size, bytes or cursor")
        finally:
            os.close(alias)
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
    a, b, name, empty, data = BASE, BASE + 8, BASE + 16, BASE + 32, BASE + 40
    calls = [
        (2, (a, 0, 0), 0),
        (77, (0, 0), -22),
        (77, (7, 0), -9),
        (77, (7, MASK), -22),
        (87, (b,), 0),
        (319, (name, 2), 1),
        (32, (1,), 2),
        (1, (1, data, 3), 3),
        (72, (2, ADD, SHRINK), 0),
        (72, (1, GET, 0), SHRINK),
        (77 | TAG, (TAG | 1, 2), -1),
        (77, (2, 3), 0),
        (77, (2, 6), 0),
        (77, (1, 3), -1),
        (8, (2, 0, 1), 3),
        (17, (1, BASE + 150, 8, 0), 6),
        (72, (2, ADD, SHRINK), 0),
        (72, (1, ADD, SEAL), 0),
        (72, (2, ADD, 0), -1),
        (72, (2, GET, 0), SHRINK | SEAL),
        (265, (1, empty, CWD, name, 4096), -18),
        (3, (1,), 0),
        (77, (2, 0), -1),
        (1, (2, data, 3), 3),
        (77, (2, 4096), 0),
        (77, (2, 4097), -27),
        (17, (2, BASE + 171, 6, 0), 6),
        (3, (2,), 0),
        (319, (name, 2), 1),
        (72, (1, GET, 0), 0),
        (77, (1, 6), 0),
        (77, (1, 0), 0),
        (3, (1,), 0),
        (2, (name, os.O_CREAT | 2, 0o600), 1),
        (1, (1, data, 3), 3),
        (77, (1, 1), 0),
        (77, (1, 4), 0),
        (17, (1, BASE + 198, 6, 0), 4),
        (8, (1, 0, 1), 3),
        (72, (1, GET, 0), -22),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[150:156] = b"abc" + bytes(3)
    page[171:177] = b"abcabc"
    page[198:202] = b"a" + bytes(3)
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
    (output / "memfd-shrink-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
