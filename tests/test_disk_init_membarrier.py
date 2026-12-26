#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux memory barrier registration and command validation."""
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
import test_disk_init_process_ops as tasks
import test_disk_init_personality as modes
from test_disk_init_credential_guest import check
from build_disk_init_membarrier import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
NUMBER, STATE = 324, 122792
QUERY, GLOBAL, FAST, REG_GLOBAL, PRIVATE, REG_PRIVATE = 0, 1, 2, 4, 8, 16
RSEQ, REG_RSEQ, READ = 128, 256, 512
REGISTRATIONS = REG_GLOBAL | REG_PRIVATE | REG_RSEQ
SUPPORTED = GLOBAL | FAST | PRIVATE | RSEQ | READ | REGISTRATIONS
DIRECT = {*modes.DIRECT, NUMBER}
OPTIONS = modes.OPTIONS
abi_checks = modes.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def verify(ns, command, flags, cpu, linux=None):
    nr = NUMBER
    old, = struct.unpack_from("<Q", ns.ctx, STATE)
    page = expected = frames.PAGE
    args = (command, flags, cpu)
    cmd, fl = command & 0xffffffff, flags & 0xffffffff
    after = None
    if old & ~REGISTRATIONS:
        rc = -5
    elif fl and (fl != 1 or cmd != RSEQ):
        rc = -22
    elif cmd == QUERY:
        rc = SUPPORTED
    elif cmd == READ:
        rc = old | (REG_PRIVATE if old & REG_RSEQ else 0)
    elif cmd in (GLOBAL, FAST):
        rc = 0
    elif cmd in (REG_GLOBAL, REG_PRIVATE, REG_RSEQ):
        after, rc = old | cmd, 0
    elif cmd in (PRIVATE, RSEQ):
        rc = 0 if old & (cmd << 1) else -1
    else:
        rc = -22
    if linux:
        result = linux.syscall(NUMBER, *(C.c_ulong(n) for n in args))
        got = -C.get_errno() if result == -1 else result
        if cmd == QUERY and not fl and got >= 0:
            got &= SUPPORTED
        require(got == rc, f"Linux command {args} got {got} wanted {rc}")
    frame = frames.registers(TAG | nr, args)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "membarrier frame rejected")
    if after is not None:
        struct.pack_into("<Q", ctx, STATE, after)
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"membarrier {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for registrations in itertools.product((0, REG_GLOBAL), (0, REG_PRIVATE), (0, REG_RSEQ)):
        for cmd, flags in itertools.product(range(1024), (0, 1, 2)):
            struct.pack_into("<Q", ns.ctx, STATE, sum(registrations))
            verify(ns, TAG | cmd, TAG | flags, MASK)
    for value in (1, 32, 128, 512, MASK):
        struct.pack_into("<Q", ns.ctx, STATE, value)
        verify(ns, READ, 0, MASK)
        verify(ns, REG_PRIVATE, 0, 0)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    for change in (None, REG_GLOBAL, REG_RSEQ, REG_PRIVATE):
        if change is not None:
            verify(ns, change, 0, MASK, linux)
            verify(ns, change | TAG, TAG, 1, linux)
        commands = (QUERY, GLOBAL, FAST, PRIVATE, RSEQ, READ, 3, 9, 1024, 0xffffffff)
        for cmd in commands:
            for flags in (0, 1, 2, MASK):
                for cpu in ((0, 1, 0x7fffffff, MASK) if cmd == RSEQ else (MASK,)):
                    verify(ns, cmd | TAG, flags | TAG, cpu, linux)
        for cmd in (REG_GLOBAL, REG_PRIVATE, REG_RSEQ):
            verify(ns, cmd, 1, 0, linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    sequence = [(QUERY, 0, SUPPORTED), (READ, 0, 0), (GLOBAL, 0, 0), (FAST, 0, 0),
                (PRIVATE, 0, -1), (REG_PRIVATE, 1, -22), (REG_GLOBAL, 0, 0),
                (READ, 0, REG_GLOBAL), (PRIVATE, 0, -1), (RSEQ, 1, -1),
                (REG_RSEQ, 0, 0), (READ, 0, REGISTRATIONS), (PRIVATE, 0, -1),
                (REG_PRIVATE, 0, 0), (REG_PRIVATE, 0, 0), (PRIVATE, 0, 0),
                (RSEQ, 1, 0), (RSEQ, 2, -22), (RSEQ, 0, 0), (32, 0, -22),
                (64, 0, -22), (3, 0, -22), (READ, 0, REGISTRATIONS)]
    calls = [(NUMBER | TAG, (cmd | TAG, flags | TAG, MASK), result)
             for cmd, flags, result in sequence]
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
    (output / "membarrier-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
