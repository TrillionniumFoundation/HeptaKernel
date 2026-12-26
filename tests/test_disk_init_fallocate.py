#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare dense RAM fallocate mutation, live aliases, and Linux file contents."""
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
from test_disk_init_credential_guest import check
from test_x86_vfs_sendfile import Case, DATA
from build_disk_init_fallocate import build, require

BASE, MASK, TAG = dirs.BASE, dirs.MASK, dirs.TAG
START, STOP = 70112, 79136
MAX = (1 << 63) - 1
LEGAL = (0, 1, 3, 8, 16, 17, 32, 64, 65, 128)


def expected(case, fd, mode, pos, amount, graph):
    if fd not in (1, 5):
        return -9
    if pos < 0 or amount <= 0:
        return -22
    if mode not in LEGAL:
        return -95
    if not case.omode & 2:
        return -9
    end = pos + amount
    if end > 4096:
        return -27
    if mode not in (0, 1, 16, 17):
        return -95
    inode = int(not case.reverse)
    at = 768 + 4112 * inode
    size = case.old if mode & 1 else max(case.old, end)
    clear_start = min(case.old, pos) if mode & 16 else case.old
    clear_end = min(end, size)
    if clear_end > clear_start:
        if case.version == MASK:
            return -75
        struct.pack_into("<QQ", graph, at, case.version + 1, size)
        graph[at + 16 + clear_start:at + 16 + clear_end] = bytes(clear_end - clear_start)
    return 0


def verify(ns, case, fd, mode, pos, amount, *, corrupt=None):
    frame = frames.registers(TAG | 285, (TAG | fd, TAG | mode, pos & MASK))
    frame[5] = amount & MASK
    ctx = bytearray(ns.ctx)
    graph = case.buffers()[2]
    if corrupt is not None:
        graph[corrupt] ^= 255
    ctx[START:STOP] = graph
    if corrupt is not None or case.pin == (1 if case.reverse else 2):
        result = -5
    else:
        result = expected(case, fd, mode, pos, amount, graph)
    status, raw, page, actual = frames.invoke(ns.fn, frame, bytes(ctx))
    ctx[START:STOP] = graph
    struct.pack_into("<18Q", ctx, STOP, *(frame[i] for i in dirs.task.REGISTERS),
                     1, result & MASK)
    frame[14] = result & MASK
    require(status == 0 and raw == struct.pack("<20Q", *frame) and page == frames.PAGE
            and actual == ctx, f"fallocate {fd} {mode} {pos} {amount} {case} expected {result}")
    ns.calls += 1
    at = 768 + 4112 * int(not case.reverse)
    size, = struct.unpack_from("<Q", graph, at + 8)
    return result, graph[at + 16:at + 16 + size]


def host_checks(path, *, files=False):
    ns = sx.namespace(path)
    intervals = ((-1, 0), (-1, 8), (0, -1), (0, 0), (0, 1), (2, 2), (4, 6), (4, 99),
                 (128, 10), (0, 4096), (4095, 1), (4096, 1), (MAX, 1), (MAX, MAX))
    modes = (*LEGAL, 2, 4, 9, 18, 33, 129, 0xffffffff)
    for fd, mode, access, (pos, amount) in itertools.product(
            (1, 5, 6, 8, 0xffffffff), modes, (1, 2, 3), intervals):
        verify(ns, Case(omode=access), fd, mode, pos, amount)
    for reverse, version, old, mode, (pos, amount) in itertools.product(
            (True, False), (MASK - 1, MASK), (0, 1, 5, 4096), (0, 1, 16, 17), intervals):
        verify(ns, Case(reverse=reverse, old=old, version=version, append=True),
               5, mode, pos, amount)
    for at in (32 + 8, 32 + 16, 32 + 24, 256 + 16, 384 + 6 * 48 + 40, 777, 4889,
               8992, 9008, 9016):
        verify(ns, Case(), 5, 16, 1, 6, corrupt=at)
    for mode in (0, 1, 16, 17):
        verify(ns, Case(pin=2), 5, mode, 1, 6)
        verify(ns, Case(pin=1), 5, mode, 1, 6)
    return dict(frames=ns.calls, retained=sx.host_checks(path, files=files))


def linux_child(path, volume):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    # The output filesystem can be tmpfs. Select a filesystem with ZERO_RANGE
    # explicitly when available and report its support in the result.
    with tempfile.TemporaryDirectory(dir=volume) as root:
        name = Path(root) / "target"
        with name.open("w+b", buffering=0) as dst, name.open("rb", buffering=0) as rd:
            writer = dst.fileno()
            probe = linux.syscall(285, writer, 16, C.c_ulong(1), C.c_ulong(5))
            zero_range = probe == 0
            require(zero_range or C.get_errno() == 95, "unexpected ZERO_RANGE probe")
            modes = (0, 1, 2, 4, 16, 17, 0xffffffff) if zero_range else (0, 1, 2, 4, 0xffffffff)
            intervals = ((0, 0), (-1, 8), (2, -1), (0, 1), (0, 4096), (2, 2),
                         (4, 6), (31, 7), (128, 10), (4095, 1), (MAX, 1))
            for old, mode, access, (pos, amount) in itertools.product(
                    (0, 1, 6, 128, 4096), modes, (1, 3), intervals):
                case = Case(old=old, omode=access)
                fd = writer if access == 3 else rd.fileno()
                os.ftruncate(writer, 0)
                os.pwrite(writer, DATA[1][:old], 0)
                os.lseek(fd, case.y, os.SEEK_SET)
                call = linux.syscall(285, C.c_ulong(TAG | fd), C.c_ulong(TAG | mode),
                                     C.c_ulong(pos), C.c_ulong(amount))
                rc = -C.get_errno() if call == -1 else call
                result, data = verify(ns, case, 5, mode, pos, amount)
                require(rc == result and os.fstat(fd).st_size == len(data)
                        and os.pread(fd, 4096, 0) == data and os.lseek(fd, 0, os.SEEK_CUR) == case.y,
                        f"Linux {old} {mode} {access} {pos} {amount} got {rc} expected {result}")
    print(json.dumps(dict(matches=ns.calls, zero_range=zero_range)))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb", "movabs $0x6168706c61, %rax", "movq %rax, 0x600000",
            "movabs $0x61746562, %rax", "movq %rax, 0x600010"]
    page = bytearray(frames.PAGE)
    page[:8] = b"alpha\0\0\0"
    page[16:24] = b"beta\0\0\0\0"
    calls = [
        (2, (BASE, 0, 0), 0),
        (2, (BASE + 16, 2, 0), 1),
        (32, (1,), 2),
        (8, (2, 9, 0), 9),
        (285, (0, 0, 1, 16), -9),
        (285, (1, 1, 300, 50), 0),
        (8, (1, 0, 2), 205),
        (8, (1, 9, 0), 9),
        (285 | TAG, (2 | TAG, 0 | TAG, 211, 9), 0),
        (8, (1, 0, 1), 9),
        (285, (1, 17, 198, 100), 0),
        (332, (2, 0, 0x1000, 0x7ff, BASE + 512), 0),
        (17, (2, BASE + 101, 40, 185), 35),
        (285, (2, 16, 3, 7), 0),
        (17, (1, BASE + 201, 16, 0), 16),
        (285, (2, 0, 4096, 1), -27),
        (285, (2, 2, 0, 4), -95),
        (285, (2, 0, MASK, 4), -22),
        (285, (2, 0, 0, 0), -22),
        (285, (2, 16, 4094, 2), 0),
        (332, (dirs.CWD, BASE + 16, 0, 0x7ff, BASE + 1024), 0),
        (17, (2, BASE + 301, 16, 4080), 16),
        (8, (2, 0, 1), 9),
        (3, (2,), 0),
        (285, (2, 0, 0, 0), -9),
        (3, (1,), 0),
        (3, (0,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    beta = b"Beta\n" * 41
    page[101:136] = beta[185:198] + bytes(22)
    page[201:217] = beta[:3] + bytes(7) + beta[10:16]
    page[301:317] = bytes(16)
    page[512:768] = sx.statx(2, 0o100600, 220)
    page[1024:1280] = sx.statx(2, 0o100600, 4096)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library, output], timeout=60)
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
    (output / "fallocate-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))
