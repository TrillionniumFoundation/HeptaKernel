#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check F_SEAL_GROW across all admitted RAM file write operations."""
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
import test_disk_init_memfd_write as writes
import test_disk_init_memfd_shrink as shrink
import test_disk_init_memfd as memfd
from test_disk_init_credential_guest import check
from build_disk_init_memfd_grow import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GRAPH, ADD, GET, GROW = create.GRAPH, memfd.ADD, memfd.GET, 4
DATA, VECTOR, SRC, DST = writes.DATA, writes.VECTOR, writes.SRC, writes.DST
abi_checks = writes.abi_checks


def fixture(ns, inode, seals, cursor=0):
    writes.fixture(ns, inode, seals)
    struct.pack_into("<Q", ns.ctx, GRAPH + 384 + 16, cursor)


def raw_guard(library):
    call = C.CDLL(str(library)).seal_guard
    call.argtypes = [C.c_void_p, C.c_size_t] * 3
    call.restype = C.c_uint64
    return call


def check_guard(ns, fn, nr, args, denied, user=None):
    if user is None:
        user = writes.page()
    frame = frames.registers(TAG | nr, args[:3])
    for index, arg in zip((5, 7, 6), args[3:]):
        frame[index] = arg
    data = [struct.pack("<20Q", *frame), bytes(user), bytes(ns.ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + part + frames.CANARY, len(part) + 128)
               for part in data]
    argv = [arg for buf, part in zip(buffers, data, strict=True)
            for arg in (C.byref(buf, 64), len(part))]
    answer = fn(*argv)
    require(answer == (5064261 if denied else 0), f"guard {nr} {args} returned {answer}")
    for buf, part in zip(buffers, data, strict=True):
        require(buf.raw == frames.CANARY + part + frames.CANARY, "guard mutated an argument")
    ns.calls += 1


def requests(fd, pos):
    return (
        (1, (fd, DATA, 3)),
        (18, (fd, DATA, 3, pos)),
        (20, (fd, VECTOR, 2)),
        (296, (fd, VECTOR, 2, pos, 0)),
        (328, (fd, VECTOR, 2, pos, 0, 0)),
        (328, (fd, VECTOR, 2, MASK, 0, 0)),
        (40, (fd, 1, 0, 3)),
        (40, (fd, 1, SRC, 3)),
        (326, (1, 0, fd, 0, 3, 0)),
        (326, (1, SRC, fd, DST, 3, 0)),
        (285, (fd, 0, pos, 3)),
        (285, (fd, 1, pos, 3)),
    )


def host_checks(library):
    ns = create.sx.namespace(library)
    guard = raw_guard(library)
    for inode, prior in itertools.product((1, 2), range(0, 32, 2)):
        seals = prior | GROW
        fixture(ns, inode, prior)
        memfd.seal(ns, ADD, GROW, 0, fd=7, inode=inode, marker=seals + 1)
        memfd.seal(ns, GET, 0, seals)
        shrink.truncate(ns, 7, 9, -1, inode)
        shrink.truncate(ns, 0, 8, 0, inode)
        shrink.truncate(ns, 0, 7, -1 if seals & 2 else 0, inode)
        shrink.truncate(ns, 7, 8, 0 if seals & 2 else -1, inode)
        memfd.seal(ns, ADD, 1, 0, inode=inode, marker=seals + 2)
        memfd.seal(ns, ADD, 0, -1)
    for inode, pos, fd in itertools.product((1, 2), range(11), (0, 7)):
        fixture(ns, inode, GROW, pos)
        data = writes.page()
        struct.pack_into("<Q", data, DST - BASE, pos)
        for nr, args in requests(fd, pos):
            denied = pos + 3 > 8
            check_guard(ns, guard, nr, args, denied, data)
            if denied:
                writes.verify(ns, nr, args, -1, data)
        for append, rwf in itertools.product((0, 1024), (0, 16, 32)):
            struct.pack_into("<Q", ns.ctx, GRAPH + 384 + 32, append)
            forced = rwf == 16 or (append and rwf != 32)
            check_guard(ns, guard, 328, (fd, VECTOR, TAG | 2, 0, 0, TAG | rwf), forced)
    fixture(ns, 1, GROW)
    for count in (0, 1, 2, 4, 7, 8, 9, 4096, MASK):
        for offset in (0, 1, 7, 8, 9, 4096):
            check_guard(ns, guard, 18, (7, DATA, count, offset),
                        count != 0 and offset + count > 8)
    for count in range(1, 257):
        user = bytearray(4096)
        struct.pack_into("<2Q", user, 16 * (count - 1), DATA, 9)
        check_guard(ns, guard, 20, (7, BASE, TAG | count), True, user)
    # Source EOF bounds the real transfer before the destination growth check.
    source_size, = struct.unpack_from("<Q", ns.ctx, GRAPH + 4888)
    for available in range(5):
        data = writes.page()
        struct.pack_into("<Q", data, SRC - BASE, source_size - available)
        struct.pack_into("<Q", data, DST - BASE, 6)
        check_guard(ns, guard, 326, (1, SRC, 7, DST, 8, 0), available > 2, data)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    guard = raw_guard(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    for inode, pos in itertools.product((1, 2), range(11)):
        fixture(ns, inode, GROW, pos)
        output = os.memfd_create("no-grow", os.MFD_ALLOW_SEALING)
        source = os.memfd_create("source", 0)
        table = {0: output, 7: os.dup(output), 1: source}
        try:
            os.pwrite(output, b"preserve", 0)
            os.pwrite(source, b"readable", 0)
            require(linux.syscall(72, output, ADD, GROW) == 0 and
                    linux.syscall(72, table[7], GET, 0) == GROW, "Linux growth seal")
            for fd in (0, 7):
                for nr, args in requests(fd, pos):
                    os.lseek(output, pos, os.SEEK_SET)
                    os.lseek(source, 0, os.SEEK_SET)
                    data = C.create_string_buffer(4096)
                    address = C.addressof(data)
                    memory = writes.page(address)
                    user = writes.page()
                    for page_ in (memory, user):
                        struct.pack_into("<Q", page_, DST - BASE, pos)
                    data.raw = bytes(memory)
                    actual = list(args)
                    actual[0] = table[args[0]]
                    if nr == 40:
                        actual[1] = source
                    if nr == 326:
                        actual[2] = table[args[2]]
                    for i, arg in enumerate(args):
                        if BASE <= arg < BASE + 4096:
                            actual[i] = address + arg - BASE
                    before = os.pread(output, 4096, 0)
                    rc = linux.syscall(nr, *(C.c_ulong(x) for x in actual))
                    result = -C.get_errno() if rc == -1 else rc
                    denied = pos + 3 > 8
                    require(result == (-1 if denied else 0 if nr == 285 else 3),
                            f"Linux {nr} position {pos} returned {result}")
                    check_guard(ns, guard, nr, args, denied, user)
                    if denied:
                        require(data.raw == bytes(memory) and
                                os.pread(output, 4096, 0) == before and
                                os.lseek(output, 0, os.SEEK_CUR) == pos and
                                os.lseek(source, 0, os.SEEK_CUR) == 0, "Linux refused write")
                        writes.verify(ns, nr, args, -1, user)
                    require(os.fstat(output).st_size == 8, "Linux growth seal changed size")
            for length in (8, 9, 3, 4, 0):
                result = linux.syscall(77, table[7], length)
                shrink.truncate(ns, 7, length, -C.get_errno() if result == -1 else result, inode)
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
    for off, value in ((117, data), (125, 0), (133, data), (141, 3), (171, 1), (180, 7)):
        struct.pack_into("<Q", page, off, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    calls = [
        (2, (a, 0, 0), 0),
        (87, (b,), 0),
        (319, (name, 2), 1),
        (32, (1,), 2),
        (1, (1, data, 3), 3),
        (77, (2, 8), 0),
        (72, (2, ADD, GROW), 0),
        (72, (1, GET, 0), GROW),
        (1, (2, data, 3), 3),
        (1, (1, data, 3), -1),
        (18, (2, data, 3, 5), 3),
        (18, (1, data, 3, 6), -1),
        (20, (1, VECTOR, 2), -1),
        (296, (2, VECTOR, 2, 6, 0), -1),
        (328, (1, VECTOR, 2, MASK, 0, 0), -1),
        (40, (2, 0, SRC, 3), -1),
        (326, (0, SRC, 1, DST, 3, 0), -1),
        (285, (2, 0, 5, 3), 0),
        (285, (1, 1, 6, 3), -1),
        (8, (1, 0, 1), 6),
        (8, (0, 0, 1), 0),
        (17, (1, BASE + 200, 10, 0), 8),
        (72, (1, 4, 1024), 0),
        (18, (1, data, 3, 0), -1),
        (328, (2, VECTOR, 2, 0, 0, 32), 3),
        (72, (1, 4, 0), 0),
        (328, (2, VECTOR, 2, 0, 0, 16), -1),
        (77, (1, 6), 0),
        (77, (2, 7), -1),
        (72, (1, ADD, 2), 0),
        (72, (2, GET, 0), 6),
        (77, (1, 5), -1),
        (77, (2, 6), 0),
        (17, (2, BASE + 220, 8, 0), 6),
        (3, (1,), 0),
        (1, (2, data, 3), -1),
        (3, (2,), 0),
        (319, (name, 2), 1),
        (72, (1, GET, 0), 0),
        (77, (1, 16), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[200:208] = b"abcababc"
    page[220:226] = b"abcaba"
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
    (output / "memfd-grow-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
