#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check path-based xflags, descriptor agreement and namespace changes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
import tempfile
from functools import partial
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
import test_disk_init_file_attr as attrs
from test_disk_init_credential_guest import check
from build_disk_init_file_attr_path import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET, EMPTY = attrs.GET, attrs.SET, attrs.EMPTY
DIRECT, LOCAL, OPTIONS = attrs.DIRECT, attrs.LOCAL, attrs.OPTIONS
STATE = attrs.STATE
selector_checks = attrs.selector_checks
abi_checks = partial(tasks.abi_checks, path_lookup=True)


def verify(ns, nr, name, fd, value=0, *, flags=0, pos=7, linux=None):
    at = 141 if not 112 <= pos <= 176 else 300
    args = (TAG | fd, BASE + pos, BASE + at, 24, TAG | flags)
    page = bytearray(frames.PAGE)
    if nr == SET:
        struct.pack_into("<Q4I", page, at, value, 0, 0, 0, 0)
    payload = name + bytes(1)
    page[pos:pos + len(payload)] = payload
    require(len(page) == 4096, "name outside page")
    expected = page.copy()
    key = name.removeprefix(b"/")
    slot = STATE + int(key == b"beta")
    after = None
    if flags & ~(EMPTY | 256):
        rc = -22
    elif nr == SET and value == 4:
        rc = -22
    elif fd != CWD and not name.startswith(b"/"):
        rc = -20 if fd in attrs.LIVE else -9
    elif key in (b"", b".", b"dir0"):
        rc = -95
    elif key not in (b"alpha", b"beta"):
        rc = -2
    elif nr == SET:
        after, rc = value, 0
    else:
        struct.pack_into("<3Q", expected, at, ns.ctx[slot], 0, 0)
        rc = 0
    if linux:
        libc, table = linux
        data = C.create_string_buffer(bytes(page), len(page))
        base = C.addressof(data)
        command = (TAG | table.get(fd, 0xffffffff), base + pos, base + at, 24, TAG | flags)
        result = libc.syscall(nr, *(C.c_ulong(q) for q in command))
        got = -C.get_errno() if result == -1 else result
        require(got == rc and data.raw == expected,
                f"Linux named file_attr {nr} {name} {args} got {got} expected {rc}")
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
    for name, fd in itertools.product((b"alpha", b"beta", b"/alpha", b"/beta", b"fresh",
                                       b"/", b"dir0"), (0, 1, 2, CWD, 0xffffffff)):
        for value, flags in itertools.product((0, 64, 128, 192, 4), (0, 256, EMPTY, EMPTY | 256, 1)):
            verify(ns, SET, name, fd, value, flags=flags)
            verify(ns, GET, name, fd, flags=flags)
    for pos in range(4091):
        verify(ns, GET, b"alpha", CWD, pos=pos)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    ofd.fixture(ns, same=False)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        for filename in ("alpha", "beta"):
            Path(filename).write_bytes(b"X")
        table = {0: os.open("alpha", os.O_RDWR), 1: os.open("beta", os.O_RDWR), CWD: CWD}
        linux = (libc, table)
        try:
            for name, fd, flags in itertools.product((b"alpha", b"beta", b"missing"), (0, 2, CWD),
                                                       (0, 256, EMPTY, EMPTY | 256, 1)):
                for value in (0, 64, 128, 192, 4):
                    verify(ns, SET, name, fd, value, flags=flags, linux=linux)
                    verify(ns, GET, name, fd, flags=flags, linux=linux)
                    attrs.verify(ns, GET, int(name == b"beta"), linux=linux)
        finally:
            os.close(table[0])
            os.close(table[1])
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
    for at, value in ((64, attrs.NOATIME), (96, 192), (128, 4)):
        struct.pack_into("<3Q", page, at, value, 0, 0)
        for j, word in enumerate((value, 0, 0)):
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + at + 8*j:#x}"])
    calls = [
        (SET, (CWD, a, noatime, 24, 0), 0),
        (SET, (CWD, b, both, 24, 256), 0),
        (2, (a, 2, 0), 0), (GET, (0, 0, BASE + 177, 24, EMPTY), 0),
        (GET, (0, a, BASE + 207, 24, 0), -20),
        (GET, (CWD, name, BASE + 237, 24, 0), -2),
        (GET, (CWD, b, BASE + 267, 24, 0), 0),
        (82, (a, name), 0), (GET, (CWD, a, BASE + 297, 24, 0), -2),
        (GET, (CWD, name, BASE + 327, 24, 0), 0),
        (87, (b,), 0), (86, (name, b), 0),
        (GET, (CWD, b, BASE + 357, 24, 0), 0),
        (SET, (CWD, b, both, 24, EMPTY), 0),
        (GET, (CWD, name, BASE + 387, 24, 0), 0),
        (GET, (0, 0, BASE + 417, 24, EMPTY), 0),
        (SET, (CWD, name, unknown, 24, 0), -22),
        (GET, (CWD, b, BASE + 447, 24, 0), 0),
    ]
    for at, value in ((177, 64), (267, 192), (327, 64), (357, 64), (387, 192),
                      (417, 192), (447, 192)):
        struct.pack_into("<3Q", page, at, value, 0, 0)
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
    (output / "file_attr_path-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
