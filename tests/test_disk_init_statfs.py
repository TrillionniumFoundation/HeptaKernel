#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the real RAM file and directory limits through Linux statfs frames."""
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
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_directories as dirs
import test_disk_init_directory_statx as sx
import test_disk_init_file_create as create
import test_disk_init_file_lifetime as lifetime
from test_disk_init_credential_guest import check
from build_disk_init_statfs import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
PATH = BASE + 11


def record(blocks, dirs_free):
    return struct.pack("<11Q32x", 0x484b4653, 4096, 2, blocks, blocks, 11,
                       blocks + dirs_free, 1, 31, 4096, 0x26)


def verify(ns, target, output, rc, *, blocks=0, dirs_free=0, pointer=PATH):
    byfd = isinstance(target, int)
    arg = TAG | target if byfd else pointer
    nr = 138 if byfd else 137
    frame = frames.registers(TAG | nr, (arg, output, MASK))
    page = bytearray(frames.PAGE)
    if not byfd:
        page[11:12 + len(target)] = target + b"\0"
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    blocks_in = [C.create_string_buffer(frames.CANARY + item + frames.CANARY,
                                        len(item) + 128) for item in roots]
    argv = [part for buf, item in zip(blocks_in, roots, strict=True)
            for part in (C.byref(buf, 64), len(item))]
    require(ns.fn(*argv) == 0, "statfs frame rejected")
    struct.pack_into("<18Q", ctx, frames.SAVED, *(frame[i] for i in dirs.task.REGISTERS),
                     1, rc & MASK)
    frame[14] = rc & MASK
    if not rc:
        page[output - BASE:output - BASE + 120] = record(blocks, dirs_free)
    for i, (buf, data) in enumerate(zip(blocks_in, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw == frames.CANARY + data + frames.CANARY,
                f"statfs {target!r} output {output:#x}, expected {rc} root {i}")
    ns.calls += 1


def host_checks(path):
    ns = sx.namespace(path)
    names = (0, 1, 5, 7, b"alpha", b"/beta", b"dir0", b"/dir7", b"/", b".", b"..",
             b"/.", b"/..")
    for off in range(4096):
        verify(ns, names[off % len(names)], BASE + off, 0 if off <= 3976 else -14)
    for output in (0, BASE - 1, BASE + 4096, BASE + (1 << 32), MASK):
        for target in (b"/", b"alpha", 7):
            verify(ns, target, output, -14)
        verify(ns, b"alpha", BASE, -14, pointer=output)
        verify(ns, 3, output, -9)
        verify(ns, b"gone", output, -2)
    for target, error in ((2, -9), (8, -9), (MASK, -9), (b"", -2), (b"none", -2),
                          (b"long/name", -95), (b"x" * 32, -36), (b"...", -2)):
        verify(ns, target, BASE, error)
    for pos in (65608, 65647, 65656, 65695, create.GRAPH + 40, create.GRAPH + 8992,
                create.GRAPH + 9008, create.modes.MODES + 1, dirs.DIR + 8):
        ns.ctx[pos] ^= 255
        verify(ns, b"/", BASE, -5)
        verify(ns, 0, BASE, -5)
        ns.ctx[pos] ^= 255
    for mask, free, pin in itertools.product(range(256), ((), (0,), (1,), (0, 1)), range(3)):
        create.populate(ns, free=free, pin=pin)
        for row in range(8):
            begin = dirs.DIR + row * 48
            data = dirs.row(f"dir{row}".encode(), 0o711) if mask & (1 << row) else bytes(48)
            ns.ctx[begin:begin + 48] = data
        available = len(free) - int(pin - 1 in free)
        verify(ns, b".", BASE + 67, 0, blocks=available, dirs_free=8 - mask.bit_count())
    create.populate(ns, free=(0, 1))
    struct.pack_into("<Q", ns.ctx, create.GRAPH + 768, MASK)
    verify(ns, b"/", BASE, 0, blocks=1)
    ns.ctx[create.GRAPH:frames.SAVED] = sx.Case().buffers()[2]
    lifetime.entry(ns.ctx, 0, None)
    lifetime.entry(ns.ctx, 1, None)
    verify(ns, 5, BASE, 0)
    verify(ns, 7, BASE + 3, 0)
    verify(ns, b"alpha", BASE, -2)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.mkdir("dir0")
        with open("alpha", "w+b") as file:
            ident = None
            for target in (b".", b"..", b"dir0", b"alpha", 7):
                nr = 138 if isinstance(target, int) else 137
                arg = file.fileno() if nr == 138 else C.c_char_p(target)
                for offset in range(64):
                    buffer = C.create_string_buffer(248)
                    C.memset(buffer, 0xa5, 248)
                    require(linux.syscall(nr, arg, C.byref(buffer, offset)) == 0, "Linux statfs")
                    require(buffer.raw[:offset] == b"\xa5" * offset and
                            buffer.raw[offset + 120:] == b"\xa5" * (128 - offset),
                            "Linux statfs layout")
                    values = struct.unpack_from("<15Q", buffer, offset)
                    fields = tuple(values[i] for i in (0, 1, 7, 8, 9, 10))
                    if ident is None:
                        ident = fields
                    require(ident == fields and values[1] and values[9] and values[10] & 32
                            and values[2] >= values[3] >= values[4] and values[5] >= values[6],
                            "Linux statfs identity and capacity bounds")
                    verify(ns, target, BASE + offset, 0)
            os.unlink("alpha")
            lifetime.entry(ns.ctx, 0, None)
            require(linux.syscall(138, file.fileno(), C.byref(buffer)) == 0, "Linux held fd")
            verify(ns, 7, BASE, 0)
            for nr, arg, target, error in ((137, C.c_char_p(b"alpha"), b"alpha", 2),
                                           (137, C.c_char_p(b""), b"", 2), (138, -1, MASK, 9),
                                           (137, C.c_char_p(b"."), b".", 14),
                                           (138, file.fileno(), 7, 14)):
                require(linux.syscall(nr, arg, None) == -1 and C.get_errno() == error,
                        "Linux statfs error priority")
                verify(ns, target, 0, -error)
        os.chdir("..")
    print(ns.calls)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"new"), (24, b"/"), (32, b".")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, new, root, dot = BASE, BASE + 8, BASE + 16, BASE + 24, BASE + 32

    def output(offset, blocks, dirs_free):
        page[offset:offset + 120] = record(blocks, dirs_free)
        return BASE + offset

    calls = [
        (137, (root, output(61, 0, 8)), 0),
        (138, (0, 0), -9),
        (2, (a, 0, 0), 0),
        (32, (0,), 1),
        (87, (a,), 0),
        (137, (a, 0), -2),
        (138 | TAG, (0 | TAG, output(191, 0, 8)), 0),
        (3, (0,), 0),
        (83, (a, 0o700), 0),
        (137, (a, output(325, 0, 7)), 0),
        (3, (1,), 0),
        (137, (root, output(455, 1, 7)), 0),
        (87, (b,), 0),
        (137, (dot, output(585, 2, 7)), 0),
        (85, (b, 0o600), 0),
        (138, (0, output(719, 1, 7)), 0),
        (85, (new, 0o600), 1),
        (137, (b, output(851, 0, 7)), 0),
        (82, (b, new), 0),
        (138, (1, output(985, 0, 7)), 0),
        (3, (1,), 0),
        (137, (new, output(1111, 1, 7)), 0),
        (84, (a,), 0),
        (137, (dot, output(1247, 1, 8)), 0),
        (3, (0,), 0),
        (87, (new,), 0),
        (137, (root, BASE + 3977), -14),
        (137, (root, output(3976, 2, 8)), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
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
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=60)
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
    (output / "statfs-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
