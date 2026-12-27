#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check rseq v1 registration and removal in a fixed single-CPU task."""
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
from test_disk_init_credential_guest import check
from build_disk_init_rseq import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
RSEQ, SIZE, STATE = 334, 32, 122688
SIG, LOW = 0x53053053, 0xffffffff
DIRECT = {*tasks.DIRECT, RSEQ}
OPTIONS = tasks.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def verify(ns, ptr, length, flags, sig, rc, page=frames.PAGE):
    args = ptr, TAG | length, TAG | flags, TAG | sig
    frame = frames.registers(TAG | RSEQ, args[:3])
    for index, value in zip((5, 7, 6), args[3:]):
        frame[index] = value
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "rseq frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    expected = bytearray(page)
    off = ptr - BASE
    if rc == 0 and flags == 1:
        struct.pack_into("<II", expected, off, 0, LOW)
        struct.pack_into("<II", expected, off + 20, 0, 0)
        struct.pack_into("<2Q", ctx, STATE, 0, 0)
    elif rc == 0:
        expected[off:off + 28] = bytes(28)
        packed = sig | (length << 32 if length > SIZE else 0)
        struct.pack_into("<2Q", ctx, STATE, ptr, packed)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"rseq {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1
    return expected


def cycle(ptr, flag, sig):
    return (
        (ptr, SIZE, 1, sig, -22),
        (ptr, SIZE, flag, sig, 0),
        (ptr, SIZE, flag, sig, -16),
        (ptr, SIZE, flag, sig ^ 1, -1),
        (ptr + 1, SIZE, 0, sig, -22),
        (ptr, SIZE - 1, 0, sig, -22),
        (ptr, SIZE, 3, sig, -22),
        (ptr + SIZE, SIZE, 1, sig, -22),
        (ptr, SIZE, 1, sig ^ 1, -1),
        (ptr, SIZE, 1, sig, 0),
        (ptr, SIZE, 1, sig, -22),
    )


def host_checks(library, *, extended=False):
    ns = create.sx.namespace(library)
    ns.ctx[STATE - 8:STATE] = b"previous"
    ns.ctx[STATE + 16:STATE + 24] = b"adjacent"
    for ptr in range(BASE, BASE + 4096):
        if ptr % SIZE:
            verify(ns, ptr, SIZE, 0, SIG, -22)
        else:
            page = frames.PAGE
            for case in cycle(ptr, 2 if ptr & SIZE else 0, SIG ^ ptr):
                page = verify(ns, *case, page)
    for ptr, length, flags in itertools.product(
            (0, MASK, BASE - SIZE, BASE, BASE + 4096), (0, 1, 31, 32, 64), (0, 1, 2, 3, LOW)):
        if flags not in (0, 2) or ptr % SIZE or length < SIZE:
            rc = -22
        elif length > SIZE and not extended:
            rc = -95
        elif length > SIZE and ptr % 64:
            rc = -22
        else:
            rc = 0 if ptr == BASE else -14
        page = verify(ns, ptr, length, flags, LOW, rc)
        if not rc:
            page[8:20] = b"preservehere"
            verify(ns, ptr, length, 1, LOW, 0, page)
    for pointer, signature in ((0, 1), (BASE + 1, 0), (BASE - SIZE, 0),
                               (BASE + 4096, SIG), (BASE, 1 << 32)):
        struct.pack_into("<2Q", ns.ctx, STATE, pointer, signature)
        verify(ns, BASE, SIZE, 0, SIG, -5)
        verify(ns, BASE, SIZE, 1, SIG, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    # The test process needs its own unused registration slot.
    option = "glibc.pthread.rseq=0"
    if os.environ.get("GLIBC_TUNABLES") != option:
        subprocess.run([sys.executable, "-I", "-S", "-B", __file__, "--linux-child", path],
                       env=dict(os.environ, GLIBC_TUNABLES=option), check=True, timeout=120)
        return
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    expected_cpu, node = C.c_uint(), C.c_uint()
    require(linux.syscall(309, C.byref(expected_cpu), C.byref(node), None) == 0
            and expected_cpu.value == cpu, "Linux single-CPU fixture")
    memory = C.create_string_buffer(4096 + SIZE)
    base = (C.addressof(memory) + SIZE - 1) & -SIZE
    for offset, flag, sig in itertools.product(
            (0, 32, 64, 1024, 4000, 4064), (0, 2), (0, SIG, LOW)):
        C.memset(base, 0xa5, 4096)
        page = frames.PAGE
        active = False
        for ptr, length, flags, signature, expected in cycle(BASE + offset, flag, sig):
            args = base + ptr - BASE, TAG | length, TAG | flags, TAG | signature
            result = linux.syscall(RSEQ, *map(C.c_ulong, args))
            rc = -C.get_errno() if result == -1 else result
            require(rc == expected, f"Linux rseq {length} {flags} got {rc}")
            if rc == 0:
                active = flags != 1
            page = verify(ns, ptr, length, flags, signature, rc, page)
            actual = bytearray(C.string_at(base, 4096))
            if active:
                start, current, cs, mode, numa, cid = struct.unpack_from("<IIQIII", actual, offset)
                require(start == current == cpu and numa == node.value and cs == mode == 0
                        and cid < os.cpu_count(), "Linux rseq identifiers")
                struct.pack_into("<II", actual, offset, 0, 0)
                struct.pack_into("<II", actual, offset + 20, 0, 0)
            require(page == actual, "Linux rseq user record differs")
    print(json.dumps(ns.calls))


def workload(*, extended=False):
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = []
    for ptr, length, flags, sig, result in cycle(BASE + 32, 0, SIG):
        calls.append((RSEQ | TAG, (ptr, TAG | length, TAG | flags, TAG | sig), result))
    calls.extend([
        (RSEQ, (0, 32, 0, 0), -14), (RSEQ, (BASE + 1, 32, 0, 0), -22),
        (RSEQ, (BASE + 4096, 32, 0, 0), -14), (RSEQ, (BASE, 31, 0, 0), -22),
    ])
    if extended:
        calls.extend([(RSEQ, (BASE, 64, 0, 0), 0), (RSEQ, (BASE, 64, 1, 0), 0)])
        page[:28] = bytes(28)
        struct.pack_into("<I", page, 4, LOW)
    else:
        calls.append((RSEQ, (BASE, 64, 0, 0), -95))
    calls.extend([
        (RSEQ, (BASE + 4064, 32, 2, LOW), 0),
        (RSEQ, (BASE + 4064, 32, 0, LOW), -16),
    ])
    page[32:60] = bytes(28)
    struct.pack_into("<I", page, 36, LOW)
    page[4064:4092] = bytes(28)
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
    (output / "rseq-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
