#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check pathname truncate against the live graph, Linux and the booted guest."""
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
import test_disk_init_fallocate as fa
from test_disk_init_credential_guest import check
from test_x86_vfs_sendfile import Case, DATA
from build_disk_init_truncate import build, require

BASE, MASK, TAG = dirs.BASE, dirs.MASK, dirs.TAG


def verify(ns, case, name, length, rc, *, at=19, pointer=None, corrupt=None, swapped=False):
    target = int(not case.reverse)
    ptr = BASE + at if pointer is None else pointer
    frame = frames.registers(TAG | 76, (ptr, length & MASK, MASK))
    user = bytearray(frames.PAGE)
    if name is not None:
        user[at:at + len(name) + 1] = name + b"\0"
    require(len(user) == 4096, "test name extent")
    ctx = bytearray(ns.ctx)
    if swapped:
        struct.pack_into("<Q", ctx, 65600, 2)
        struct.pack_into("<Q", ctx, 65648, 1)
    graph = case.buffers()[2]
    if corrupt is not None:
        graph[corrupt] ^= 255
    ctx[fa.START:fa.STOP] = graph
    roots = (struct.pack("<20Q", *frame), bytes(user), bytes(ctx))
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY,
                                      len(data) + 128) for data in roots]
    argv = [piece for buf, data in zip(buffers, roots, strict=True)
            for piece in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "truncate frame rejection")
    struct.pack_into("<18Q", ctx, frames.SAVED, *(frame[i] for i in dirs.task.REGISTERS),
                     1, rc & MASK)
    frame[14] = rc & MASK
    inode = fa.START + 768 + target * 4112
    if rc == 0 and case.old != length:
        low, high = sorted((case.old, length))
        ctx[inode + 16 + low:inode + 16 + high] = bytes(high - low)
        struct.pack_into("<QQ", ctx, inode, case.version + 1, length)
    for i, (buf, data) in enumerate(zip(
            buffers, (struct.pack("<20Q", *frame), user, ctx), strict=True)):
        require(buf.raw == frames.CANARY + data + frames.CANARY,
                f"truncate {name} {length} {case}, expected {rc} root {i}")
    ns.calls += 1
    return ctx[inode + 16:inode + 16 + (case.old if rc else length)]


def host_checks(path, *, files=False):
    ns = sx.namespace(path)
    for size in range(4097):
        reverse = bool(size & 1)
        name = b"/alpha" if reverse else b"beta"
        verify(ns, Case(reverse=reverse, old=2048, y=3111, omode=1), name, size, 0)
    for reverse, old, version, length in itertools.product(
            (True, False), (0, 1, 17, 4096), (11, MASK - 1, MASK),
            (-1, 0, 1, 17, 73, 4096, 4097, fa.MAX)):
        case = Case(reverse=reverse, old=old, version=version)
        name = b"beta" if reverse else b"alpha"
        rc = -22 if length < 0 else -27 if length > 4096 else (
            -75 if version == MASK and length != old else 0)
        verify(ns, case, name, length, rc, swapped=True, at=4095 - len(name))
    for p in (0, BASE - 1, BASE + 4095, BASE + 4096, BASE + (1 << 32), MASK):
        verify(ns, Case(), None, 1, -14, pointer=p)
        verify(ns, Case(), None, -1, -22, pointer=p)
    for name, rc in ((b"", -2), (b"gone", -2), (b"/", -21), (b"/dir7", -21),
                     (b"dir0", -21), (b"a/b", -95), (b".", -95), (b"b" * 32, -36)):
        verify(ns, Case(), name, 4097, rc)
        verify(ns, Case(), name, -1, -22)
    for at in (40, 48, 56, 272, 712, 777, 4889, 8992, 9008, 9016):
        verify(ns, Case(), b"beta", 1, -5, corrupt=at)
    for length in (0, 6, 4096, 4097):
        verify(ns, Case(pin=2, omode=1), b"beta", length, -26)
        verify(ns, Case(pin=2), b"beta", length, -5)
        verify(ns, Case(pin=1), b"beta", length, -27 if length > 4096 else 0)
    return dict(frames=ns.calls, retained=fa.host_checks(path, files=files))


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.mkdir("dir0")
        for reverse in (False, True):
            name = b"alpha" if reverse else b"beta"
            with open(name, "w+b", buffering=0) as dst, open(name, "rb", buffering=0) as rd:
                for old, length, cursor in itertools.product(
                        (0, 1, 6, 123, 4096), (-1, 0, 1, 5, 6, 27, 4096), (0, 4, 4096)):
                    os.ftruncate(dst.fileno(), 0)
                    os.pwrite(dst.fileno(), DATA[int(not reverse)][:old], 0)
                    os.lseek(rd.fileno(), cursor, os.SEEK_SET)
                    ret = linux.syscall(76, C.c_char_p(name), C.c_ulong(length))
                    rc = -C.get_errno() if ret == -1 else ret
                    case = Case(reverse=reverse, old=old, omode=1, y=cursor)
                    data = verify(ns, case, name, length, rc)
                    require(os.fstat(rd.fileno()).st_size == len(data)
                            and os.pread(rd.fileno(), 4096, 0) == data
                            and os.lseek(rd.fileno(), 0, os.SEEK_CUR) == cursor,
                            "Linux contents or cursor")
        for name, length in itertools.product((b"gone", b"", b"dir0", None), (-1, 0, 1)):
            value = linux.syscall(76, C.c_char_p(name), C.c_ulong(length))
            require(value == -1, "unexpected path success")
            verify(ns, Case(), name, length, -C.get_errno(), pointer=0 if name is None else None)
        os.chdir("..")
    print(ns.calls)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"/alpha"), (16, b"beta"), (24, b"node")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, d = BASE + 8, BASE + 16, BASE + 24
    calls = [
        (2, (BASE, 0, 0), 0),
        (32, (0,), 1),
        (8, (1, 100, 0), 100),
        (76, (a, 9), 0),
        (8, (0, 0, 1), 100),
        (0, (0, BASE + 91, 8), 0),
        (17, (1, BASE + 119, 20, 0), 9),
        (76 | TAG, (BASE, 32), 0),
        (17, (0, BASE + 159, 36, 0), 32),
        (332, (1, 0, 0x1000, 0x7ff, BASE + 512), 0),
        (76, (BASE, 4097), -27),
        (76, (BASE, MASK), -22),
        (76, (0, MASK), -22),
        (76, (0, 0), -14),
        (83, (d, 0o777), 0),
        (76, (d, 1), -21),
        (84, (d,), 0),
        (76, (d, 1), -2),
        (76, (b, 0), 0),
        (332, (dirs.CWD, b, 0, 0x7ff, BASE + 1024), 0),
        (8, (1, 0, 1), 100),
        (3, (1,), 0),
        (3, (0,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[119:128] = b"Alpha\nAlp"
    page[159:191] = b"Alpha\nAlp" + bytes(23)
    page[512:768] = sx.statx(1, 0o100600, 32)
    page[1024:1280] = sx.statx(2, 0o100600, 0)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=20)
    result["linux"] = int(matches)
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
    (output / "truncate-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
