#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check alternate signal stack configuration and Linux failure ordering."""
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
import test_disk_init_process_ops as tasks
import test_disk_init_rseq as rseq
from test_disk_init_credential_guest import check
from build_disk_init_sigaltstack import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
ALTSTACK, STATE = 131, 122704
ONSTACK, DISABLE, AUTO = 1, 2, 1 << 31
SP = 0x40002ff0
DIRECT = {*rseq.DIRECT, ALTSTACK}
OPTIONS = rseq.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def prepare(ns, state=(0, 0, 0)):
    ns.ctx[STATE - 8:STATE + 32] = b"previous" + struct.pack("<3Q", *state) + b"adjacent"


def verify(ns, request=None, *, src=BASE + 19, dest=BASE + 97, native=None, corrupt=False):
    page = bytearray(frames.PAGE)
    if request is not None and 0 <= src - BASE <= 4072:
        addr, flags, length = request
        struct.pack_into("<QIIQ", page, src - BASE, addr, flags, 0xcccccccc, length)
    args = (src if request is not None else 0, dest, MASK)
    frame = frames.registers(TAG | ALTSTACK, args)
    ctx = bytearray(ns.ctx)
    old, bits, size = struct.unpack_from("<3Q", ctx, STATE)
    busy = not bits & AUTO and old < SP <= old + size
    reported = bits & AUTO | (DISABLE if not size else int(busy))
    rc = -5 if corrupt else 0
    expected = bytearray(page)
    if request is not None and not rc:
        if not 0 <= src - BASE <= 4072:
            rc = -14
        elif busy:
            rc = -1
        else:
            addr, flags, length = request
            mode = flags & ~AUTO
            if mode == DISABLE:
                addr, length = 0, 0
            elif mode not in (0, ONSTACK):
                rc = -22
            elif length < 2048:
                rc = -12
            if rc == 0:
                struct.pack_into("<3Q", ctx, STATE, addr, flags, length)
    if not rc and dest:
        pos = dest - BASE
        count = min(24, 4096 - pos) if 0 <= pos < 4096 else 0
        if count:
            expected[pos:pos + count] = struct.pack("<3Q", old, reported, size)[:count]
        if count < 24:
            rc = -14
    if native is not None:
        require(native == (rc, expected[97:121]), f"Linux sigaltstack {request} got {native}")
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ns.ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "sigaltstack frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"sigaltstack {request} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1
    return expected


def host_checks(library):
    ns = create.sx.namespace(library)
    prepare(ns)
    for flags, size, dest in itertools.product(
            (0, ONSTACK, DISABLE, 3, 4, AUTO, AUTO | 1, AUTO | 2, 0xffffffff),
            (0, 1, 2047, 2048, 4096, 65536), (0, BASE + 19, BASE + 123, MASK)):
        verify(ns, (BASE + 512, flags, size), dest=dest)
        verify(ns)
    for i in range(0, 4096, 3):
        verify(ns, (BASE, 0, 4096), src=BASE + i)
        verify(ns, (0, DISABLE, 0), dest=BASE + i)
    for i in range(4064, 4097):
        verify(ns, (BASE + 101, 0, 3000), dest=BASE + i)
        verify(ns, (BASE + 300, AUTO, 3000), src=BASE + i, dest=BASE + i)
    for delta in range(-28, 29):
        verify(ns, (BASE, AUTO, 2048), src=BASE + 128, dest=BASE + 128 + delta)
    for flags, distance in itertools.product((0, ONSTACK, AUTO, AUTO | 1), (-1, 0, 1, 2048, 2049)):
        prepare(ns, (SP - distance, flags, 2048))
        verify(ns)
        verify(ns, (0, DISABLE, 0), src=MASK)
        verify(ns, (0, DISABLE, 0))
    for bad in ((BASE, 0, 1), (BASE, DISABLE, 4096), (0, 7, 0), (BASE, 1 << 32, 4096)):
        prepare(ns, bad)
        verify(ns, corrupt=True)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    prepare(ns)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    memory = C.create_string_buffer(65536)
    stack = C.addressof(memory)
    disable = C.create_string_buffer(struct.pack("<3Q", 0, DISABLE, 0))
    require(linux.syscall(ALTSTACK, C.byref(disable), None) == 0, "initial stack disable")
    try:
        for flags, length in itertools.product((0, 1, 2, 3, 4, AUTO, AUTO | 1, AUTO | 2, 0xffffffff),
                                               (0, 1024, 2047, 2048, 4096, 65536)):
            for action in ("set", "query", "fault", "query"):
                data = C.create_string_buffer(struct.pack("<QIIQ", stack, flags, 0xcccccccc, length))
                record = C.create_string_buffer(b"pre" + b"\xa5" * 24 + b"post", 31)
                dest = C.c_void_p(MASK) if action == "fault" else C.byref(record, 3)
                src = None if action == "query" else C.byref(data)
                result = linux.syscall(ALTSTACK, src, dest)
                rc = -C.get_errno() if result == -1 else result
                require(record.raw[:3] == b"pre" and record.raw[-4:] == b"post", "Linux output bounds")
                verify(ns, None if src is None else (stack, flags, length),
                       dest=MASK if action == "fault" else BASE + 97, native=(rc, record.raw[3:27]))
    finally:
        require(linux.syscall(ALTSTACK, C.byref(disable), None) == 0, "final stack disable")
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    cases = [(BASE + 512, 0, 2048), (BASE + 768, AUTO, 3072), (0, DISABLE, 0),
             (BASE + 512, 3, 4096), (BASE, 0, 2047), (BASE, ONSTACK, 4096)]
    for i, (addr, flags, size) in enumerate(cases):
        for j, word in enumerate((addr, flags | TAG, size)):
            offset = 17 + i * 24 + j * 8
            struct.pack_into("<Q", page, offset, word)
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + offset:#x}"])
    first, second, disable, bad, small, on = [BASE + 17 + 24 * i for i in range(6)]
    calls = [
        (ALTSTACK, (0, BASE + 181), 0), (ALTSTACK, (first, BASE + 209), 0),
        (ALTSTACK, (0, BASE + 237), 0), (ALTSTACK, (bad, BASE + 265), -22),
        (ALTSTACK, (small, BASE + 293), -12), (ALTSTACK, (second, MASK), -14),
        (ALTSTACK, (0, BASE + 321), 0), (ALTSTACK, (on, on), 0),
        (ALTSTACK | TAG, (0, BASE + 349), 0), (ALTSTACK, (disable, BASE + 377), 0),
        (ALTSTACK, (0, BASE + 405), 0), (ALTSTACK, (MASK, BASE + 433), -14),
        (ALTSTACK, (first, 0), 0), (ALTSTACK, (0, BASE + 4072), 0),
    ]
    for at in (181, 209, 405):
        struct.pack_into("<3Q", page, at, *cases[2])
    for at in (237, 4072):
        struct.pack_into("<3Q", page, at, *cases[0])
    for at in (321, on - BASE):
        struct.pack_into("<3Q", page, at, *cases[1])
    for at in (349, 377):
        struct.pack_into("<3Q", page, at, BASE, 0, 4096)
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
    (output / "sigaltstack-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
