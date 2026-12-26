#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare x86-64 ustat fields with live RAM file and inode counters."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import os
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_accounting_ops as tasks
import test_disk_init_file_handle as parent
import test_disk_init_directories as dirs
import test_disk_init_statfs as fs
from test_disk_init_credential_guest import check
from build_disk_init_ustat import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
NUMBER, DEVICE = 136, 1
DIRECT = {*parent.DIRECT, NUMBER}
LOCAL = {*parent.LOCAL, NUMBER}
OPTIONS = parent.OPTIONS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL, options=OPTIONS)


def record(blocks, inodes):
    return struct.pack("<I4xQ16x", blocks & 0xffffffff, inodes)


def verify(ns, *, dev=DEVICE, dst=BASE + 43, blocks=0, dirs_free=0, corrupt=False):
    nr = NUMBER
    args = (TAG | dev, dst, MASK)
    page = bytearray(frames.PAGE)
    expected = page.copy()
    if dev != DEVICE:
        rc = -22
    elif corrupt:
        rc = -5
    elif not BASE <= dst <= BASE + 4064:
        rc = -14
    else:
        expected[dst - BASE:dst - BASE + 32] = record(blocks, blocks + dirs_free)
        rc = 0
    frame = frames.registers(TAG | nr, args[:3])
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "ustat frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"ustat {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for offset in range(4097):
        verify(ns, dst=BASE + offset)
    for dev, ptr in itertools.product((0, 1, 2, 256, 257, 0xffffffff), (0, BASE, MASK)):
        verify(ns, dev=dev, dst=ptr)
    for pos in (create.GRAPH + 40, create.GRAPH + 8992, create.GRAPH + 9008):
        ns.ctx[pos] ^= 255
        verify(ns, corrupt=True)
        verify(ns, dev=2)
        ns.ctx[pos] ^= 255
    for mask, free, pin in itertools.product(range(256), ((), (0,), (1,), (0, 1)), range(3)):
        create.populate(ns, free=free, pin=pin)
        for index in range(8):
            at = dirs.DIR + index * 48
            row = dirs.row(f"dir{index}".encode(), 0o711) if mask & (1 << index) else bytes(48)
            ns.ctx[at:at + 48] = row
        available = len(free) - int(pin - 1 in free)
        verify(ns, blocks=available, dirs_free=8 - mask.bit_count())
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    root = "/dev/shm"
    device = os.stat(root).st_dev
    for offset in range(128):
        expected = bytearray(frames.PAGE)
        # Concurrent tmpfs writers can change the totals. Require a
        # stable pair of statvfs observations around the raw syscall.
        # Yield between unstable samples so a file allocation burst can end.
        # A stable sample must still match every byte, including padding.
        for attempt in range(80):
            if attempt >= 16:
                time.sleep(0.001)
            data = C.create_string_buffer(frames.PAGE, len(frames.PAGE))
            before = os.statvfs(root)
            result = libc.syscall(NUMBER, C.c_ulong(TAG | device), C.byref(data, offset))
            after = os.statvfs(root)
            require(result == 0, "Linux ustat unavailable for tmpfs")
            if (before.f_bfree, before.f_ffree) == (after.f_bfree, after.f_ffree):
                break
        else:
            raise ValueError("Linux tmpfs counters unstable")
        expected[offset:offset + 32] = record(after.f_bfree, after.f_ffree)
        require(data.raw == expected, "Linux ustat fields or padding")
        verify(ns, dst=BASE + offset)
    for dev, real, error in ((DEVICE, device, 14), (0xffffffff, 0xffffffff, 22)):
        require(libc.syscall(NUMBER, C.c_ulong(TAG | real), None) == -1 and
                C.get_errno() == error, "Linux ustat error order")
        verify(ns, dev=dev, dst=0)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for pos, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b".")):
        page[pos:pos + 8] = text.ljust(8, bytes(1))
        value = int.from_bytes(page[pos:pos + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + pos:#x}"])
    a, b, fresh, root = BASE, BASE + 8, BASE + 16, BASE + 24
    calls = []

    def sample(at, blocks, dirs_free):
        page[at:at + 32] = record(blocks, blocks + dirs_free)
        page[at + 32:at + 152] = fs.record(blocks, dirs_free)
        calls.extend([(NUMBER | TAG, (TAG | DEVICE, BASE + at), 0),
                      (137, (root, BASE + at + 32), 0)])

    sample(39, 0, 8)
    calls.extend([(2, (a, 0, 0), 0), (87, (a,), 0), (83, (a, 0o700), 0)])
    sample(201, 0, 7)
    calls.append((3, (0,), 0))
    sample(365, 1, 7)
    calls.append((86, (b, fresh), 0))
    # The second name temporarily occupies the spare allocation slot.
    sample(535, 0, 7)
    calls.append((87, (b,), 0))
    sample(709, 1, 7)
    calls.extend([(87, (fresh,), 0), (84, (a,), 0)])
    sample(877, 2, 8)
    calls.append((85, (a, 0o600), 0))
    sample(1041, 1, 8)
    page[4064:] = record(1, 9)
    calls.extend([(NUMBER, (DEVICE, BASE + 4064), 0), (NUMBER, (DEVICE, BASE + 4065), -14),
                  (NUMBER, (0, 0), -22), (NUMBER, (DEVICE, 0), -14), (3, (0,), 0)])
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
    (output / "ustat-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
