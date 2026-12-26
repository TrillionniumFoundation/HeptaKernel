#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check inode xflags across empty path queries and descriptor reuse."""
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
import test_disk_init_ofd_locks as ofd
import test_disk_init_cachestat as cache
from test_disk_init_credential_guest import check
from build_disk_init_file_attr import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET, EMPTY = 468, 469, 4096
STATE = 122744
DIRECT = {*cache.DIRECT, GET, SET}
LOCAL = {*cache.LOCAL, GET, SET}
OPTIONS = cache.OPTIONS
abi_checks = tasks.abi_checks
NOATIME, NODUMP = 64, 128
LIVE = {0: 0, 7: 0, 1: 1, 5: 1}


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL, options=OPTIONS)


def verify(ns, nr, fd, value=0, *, path=0, size=24, flags=EMPTY, ptr=BASE + 3,
           ext_size=0, ext_count=0, project=0, cow=0, pad=0, linux=None):
    args = (TAG | fd, path, ptr, size, TAG | flags)
    page = bytearray(frames.PAGE)
    mapped = BASE <= ptr and ptr + size <= BASE + 4096
    at = ptr - BASE
    if nr == SET and mapped and size >= 24:
        struct.pack_into("<Q4I", page, at, value, ext_size, ext_count, project, cow)
        page[at + 24:at + size] = bytes([pad]) * (size - 24)
    if BASE <= path < BASE + 4096:
        page[path - BASE] = 0
    expected = page.copy()
    slot = STATE + LIVE.get(fd, 0)
    previous = ns.ctx[slot]
    after = None
    if flags & ~(EMPTY | 256):
        rc = -22
    elif size > 4096:
        rc = -7
    elif size < 24:
        rc = -22
    elif nr == SET and not mapped:
        rc = -14
    elif nr == SET and size > 24 and pad:
        rc = -7
    elif nr == SET and value & ~0x800ffffb:
        rc = -22
    elif path == MASK or (path == 0 and not flags & EMPTY):
        rc = -14
    elif not flags & EMPTY:
        rc = -2
    elif fd == CWD:
        rc = -95
    elif fd not in LIVE:
        rc = -9
    elif previous & ~(NOATIME | NODUMP):
        rc = -5
    elif nr == SET:
        if value & (8 | 16):
            rc = -1
        elif value & 0x1000:
            rc = -22
        elif value & ~0x800f08c2 or ext_size or project or cow:
            rc = -95
        else:
            after, rc = value & (NOATIME | NODUMP), 0
    elif mapped:
        expected[at:at + size] = bytes([previous]) + bytes(size - 1)
        rc = 0
    else:
        rc = -14
    if linux:
        libc, table = linux
        data = C.create_string_buffer(bytes(page), len(page))
        name = path if path in (0, MASK) else C.addressof(data) + path - BASE
        address = ptr if ptr in (0, MASK) else C.addressof(data) + at
        require(mapped or ptr in (0, MASK) or size > 4096, "invalid comparison buffer")
        call = (TAG | table.get(fd, 0xffffffff), name, address, size, TAG | flags)
        result = libc.syscall(nr, *(C.c_ulong(q) for q in call))
        got = -C.get_errno() if result == -1 else result
        require(got == rc and data.raw == expected,
                f"Linux file_attr {nr} {args} {value} got {got} expected {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    frame[5], frame[7] = args[3:]
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "file_attr frame rejected")
    if after is not None:
        ctx[slot] = after
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"file_attr {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    ofd.fixture(ns, same=False)
    ns.ctx[STATE + 2:STATE + 8] = b"beyond"
    for offset in range(4097):
        verify(ns, SET, 7, NOATIME, ptr=BASE + offset)
        verify(ns, GET, 0, ptr=BASE + offset)
    for flags in (*range(256), 0x800e00c2, 0x800f08c2, 0x40000, 0x80000, MASK):
        verify(ns, SET, 1, flags)
        verify(ns, GET, 5)
    for nr in (GET, SET):
        verify(ns, nr, 0, size=4096, ptr=BASE)
        verify(ns, nr, 0xffffffff, ptr=MASK)
        verify(ns, nr, 7, size=MASK)
        verify(ns, nr, 7, size=25, pad=1)
    ns.ctx[STATE] = 1
    verify(ns, GET, 7)
    verify(ns, SET, 0, NODUMP)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    ofd.fixture(ns, same=False)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    a, b = os.memfd_create("first"), os.memfd_create("second")
    table = {0: a, 1: b, 7: os.dup(a), 5: os.dup(b)}
    linux = (libc, table)
    try:
        for fd, value, length in itertools.product((0, 1, 5, 7),
                (0, NOATIME, NODUMP, 192, 2, 0x20000, 0x80000000, 1, 32, 4, MASK),
                (24, 25, 64)):
            verify(ns, SET, fd, value, size=length, linux=linux)
            verify(ns, GET, {0: 7, 1: 5, 5: 1, 7: 0}[fd], size=length, linux=linux,
                   path=BASE + 1024, flags=EMPTY | 256)
        for nr, fd, name, flags in itertools.product((GET, SET), (0, 2), (0, BASE + 1024, MASK),
                                                     (0, 256, EMPTY, EMPTY | 256, 1)):
            verify(ns, nr, fd, path=name, flags=flags, linux=linux)
        for nr, fd, size in itertools.product((GET, SET), (0, 2), (23, 24, 4097)):
            verify(ns, nr, fd, size=size, ptr=MASK, linux=linux)
        for field in ("ext_size", "ext_count", "project", "cow", "pad"):
            verify(ns, SET, 1, NODUMP, size=48, linux=linux, **{field: 1})
            verify(ns, GET, 5, linux=linux)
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
    noatime, both, unknown = BASE + 64, BASE + 96, BASE + 128
    for at, value in ((64, NOATIME), (96, 192), (128, 4)):
        struct.pack_into("<3Q", page, at, value, 0, 0)
        for j, word in enumerate((value, 0, 0)):
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + at + 8*j:#x}"])
    calls = [
        (2, (a, 2, 0), 0), (32, (0,), 1), (2, (b, 2, 0), 2),
        (SET, (0, 0, noatime, 24, EMPTY), 0),
        (GET, (1, BASE + 32, BASE + 173, 32, EMPTY), 0),
        (SET, (2, 0, both, 24, EMPTY), 0),
        (GET, (2, 0, BASE + 213, 24, EMPTY), 0),
        (GET | TAG, (0 | TAG, 0, BASE + 253, 24, TAG | EMPTY), 0),
        (SET, (1, 0, unknown, 24, EMPTY), -22),
        (GET, (0, 0, BASE + 293, 24, EMPTY), 0),
        (GET, (3, 0, MASK, 24, EMPTY), -9), (SET, (3, 0, MASK, 24, EMPTY), -14),
        (GET, (1, 0, MASK, 23, EMPTY), -22), (GET, (1, 0, MASK, 4097, EMPTY), -7),
        (GET, (1, 0, MASK, 24, EMPTY), -14), (GET, (1, BASE + 32, MASK, 24, 0), -2),
        (87, (b,), 0), (GET, (2, 0, BASE + 333, 24, EMPTY), 0), (3, (2,), 0),
        (319, (name, 2), 2), (GET, (2, 0, BASE + 373, 24, EMPTY), 0),
        (GET, (0, 0, BASE + 413, 24, EMPTY), 0),
    ]
    for at, value, size in ((173, 64, 32), (213, 192, 24), (253, 64, 24), (293, 64, 24),
                            (333, 192, 24), (373, 0, 24), (413, 64, 24)):
        page[at:at + size] = bytes([value]) + bytes(size - 1)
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
    (output / "file_attr-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
