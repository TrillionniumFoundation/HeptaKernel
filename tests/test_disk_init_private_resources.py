#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check private resource requests and ordinary descriptors against Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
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
import test_disk_init_task_policy as parent
import test_disk_init_file_attr as attrs
import test_disk_init_ofd_locks as ofd
from test_disk_init_credential_guest import check
from build_disk_init_private_resources import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
UNSHARE, SETNS = 272, 308
VM, FS, FILES, SIGHAND, THREAD, SYSVSEM = 0x100, 0x200, 0x400, 0x800, 0x10000, 0x40000
PRIVATE = VM | FS | FILES | SIGHAND | THREAD | SYSVSEM
NAMESPACES = 0x7e020080 | 0x100000
DIRECT = {*parent.DIRECT, UNSHARE, SETNS}
LOCAL = {*parent.LOCAL, UNSHARE, SETNS}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def masks():
    bits = (VM, FS, FILES, SIGHAND, THREAD, SYSVSEM)
    return [sum(bit for bit, keep in zip(bits, chosen) if keep)
            for chosen in itertools.product((False, True), repeat=len(bits))]


def verify(ns, nr, first, second=0, *, corrupt=False, linux=None):
    if nr == UNSHARE:
        if first & ~(PRIVATE | NAMESPACES):
            rc = -22
        elif first & NAMESPACES:
            rc = -95
        else:
            rc = -5 if corrupt and first & FILES else 0
    else:
        rc = -22 if first & 0xffffffff in attrs.LIVE else -9
    if linux:
        libc, live = linux
        arg = first
        if nr == SETNS:
            arg = TAG | (live if rc == -22 else 0xffffffff)
        result = libc.syscall(nr, C.c_ulong(arg), C.c_ulong(second))
        got = -C.get_errno() if result == -1 else result
        require(got == rc, f"Linux {nr} {first:#x}, {second:#x} got {got} expected {rc}")
    frame = frames.registers(TAG | nr, (first, second, MASK))
    ctx = bytearray(ns.ctx)
    status, raw, user, actual = frames.invoke(ns.fn, frame, bytes(ctx))
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    require(status == 0 and raw == struct.pack("<20Q", *frame)
            and user == frames.PAGE and actual == ctx,
            f"{nr} {first:#x} expected {rc} got {struct.unpack_from('<q', raw, 112)[0]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(path):
    ns = create.sx.namespace(path)
    ofd.fixture(ns, same=False)
    for mask in masks():
        verify(ns, UNSHARE, mask)
        for bit in range(64):
            verify(ns, UNSHARE, mask | (1 << bit))
    for fd, flags in itertools.product((*range(10), CWD, MASK), (0, 1, 0x20000, NAMESPACES, MASK)):
        verify(ns, SETNS, TAG | fd, TAG | flags)
    for pos in (create.GRAPH + 40, create.GRAPH + 8992, create.GRAPH + 9008):
        ns.ctx[pos] ^= 255
        verify(ns, UNSHARE, FILES, corrupt=True)
        verify(ns, UNSHARE, FS, corrupt=True)
        verify(ns, UNSHARE, FILES | 1, corrupt=True)
        ns.ctx[pos] ^= 255
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    ofd.fixture(ns, same=False)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    with open(__file__, "rb") as sample:
        linux = libc, sample.fileno()
        # The comparison child already owns these resources exclusively.
        for mask in masks():
            position = sample.tell()
            verify(ns, UNSHARE, mask, linux=linux)
            require(sample.tell() == position, "private file position changed")
            for invalid in (1, 0x1000, TAG, 1 << 63):
                verify(ns, UNSHARE, mask | invalid, linux=linux)
        for fd, flags in itertools.product((*range(10), CWD), (0, 1, 0x20000, NAMESPACES, MASK)):
            verify(ns, SETNS, TAG | fd, TAG | flags, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    page[:8] = b"alpha" + bytes(3)
    name = int.from_bytes(page[:8], "little")
    code.extend([f"movabs ${name:#x}, %rax", f"movq %rax, {BASE:#x}"])
    calls = [
        (UNSHARE | TAG, (0,), 0), (UNSHARE, (FS,), 0), (UNSHARE, (1,), -22),
        (UNSHARE, (TAG | FILES,), -22), (UNSHARE, (0x20000,), -95),
        (SETNS, (0, 0), -9), (2, (BASE, 0, 0), 0), (32, (0,), 1),
        (8, (0, 3, 0), 3), (UNSHARE, (FILES,), 0), (8, (1, 0, 1), 3),
        (SETNS | TAG, (TAG, 0x20000), -22), (SETNS, (1, MASK), -22),
        (UNSHARE, (PRIVATE,), 0), (8, (0, 0, 1), 3), (3, (0,), 0),
        (SETNS, (0, 0), -9), (SETNS, (1, 0), -22), (UNSHARE, (VM | SIGHAND,), 0),
        (3, (1,), 0), (SETNS, (1, 0), -9), (UNSHARE, (FILES,), 0),
    ]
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
    (output / "private_resources-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
