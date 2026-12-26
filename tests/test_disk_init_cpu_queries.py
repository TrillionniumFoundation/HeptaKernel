#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check single-BSP CPU queries through full host and two machine paths."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from build_disk_init_cpu_queries import build, require
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
from test_disk_init_credential_guest import check
import test_disk_init_rlimit as limits

BASE, MASK, HIGH = frames.BASE, frames.MASK, limits.TAG


def model(nr, args, page):
    a, b, c = args
    pid, length = a & 0xffffffff, b & 0xffffffff
    nr &= 0xffffffff
    if nr == 309:
        rc = 0
        for pointer in (a, b):
            if BASE <= pointer <= BASE + 4092:
                page[pointer-BASE:pointer-BASE+4] = bytes(4)
            elif pointer:
                rc = -14
        return rc
    if nr == 204:
        if (length * 8 & 0xffffffff) < 1 or length % 8:
            return -22
        if pid not in (0, 1):
            return -3
        if not BASE <= c <= BASE + 4088:
            return -14
        struct.pack_into("<Q", page, c - BASE, 1)
        return 8
    require(nr in (146, 147), "unexpected request")
    if pid in (1, 2):
        return 99 if nr == 146 else 1
    return 0 if pid in (0, 3, 5, 6, 7) else -22


def verify(fn, nr, args):
    frame = frames.registers(nr, args)
    status, raw, user, context = frames.invoke(fn, frame)
    expected = bytearray(frames.CONTEXT)
    page = bytearray(frames.PAGE)
    rc = model(nr, args, page)
    struct.pack_into("<18Q", expected, frames.SAVED,
                     *(frame[i] for i in limits.REGISTERS), 1, rc & MASK)
    frame[14] = rc & MASK
    require(status == 0 and raw == struct.pack("<20Q", *frame) and user == page
            and context == expected, f"CPU query mismatch: {nr} {args}")
    return rc


def linux(fn):
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    count = 0
    for nr, policy in itertools.product((146, 147), (*range(10), 0x40000000, 0xffffffff)):
        arg = C.c_ulong(HIGH | policy)
        rc = libc.syscall(nr, arg)
        require(verify(fn, nr, (arg.value, 0, 0)) == (-C.get_errno() if rc == -1 else rc),
                "Linux priority range")
        count += 1
    # Host CPU and NUMA IDs may differ. Check return and which optional stores ran.
    for first, second in itertools.product((0, 1, 2), repeat=2):
        cpu, node = C.c_uint(0xffffffff), C.c_uint(0xffffffff)
        p = C.byref(cpu) if first == 2 else C.c_void_p(first)
        q = C.byref(node) if second == 2 else C.c_void_p(second)
        rc = libc.syscall(309, p, q, None)
        actual = -C.get_errno() if rc == -1 else rc
        args = (BASE if first == 2 else first, BASE + 8 if second == 2 else second, MASK)
        require(verify(fn, 309, args) == actual, "Linux getcpu result")
        require((cpu.value != 0xffffffff) == (first == 2)
                and (node.value != 0xffffffff) == (second == 2), "Linux getcpu effects")
        count += 1
    for length in (0, 1, 7, 9, 1 << 29, 1 << 31, 0xffffffff):
        rc = libc.syscall(204, 0, C.c_uint(length), None)
        require(rc == -1 and -C.get_errno() == verify(fn, 204, (0, length, 0)),
                "Linux affinity length admission")
        count += 1
    # The host's cpumask width and topology are not part of the one-CPU fixture.
    mask = C.create_string_buffer(4096)
    rc = libc.syscall(204, 0, 4096, C.byref(mask))
    require(0 < rc <= 4096 and rc % 8 == 0, "invalid host cpumask length")
    bits = int.from_bytes(mask.raw[:rc], "little")
    require(bits == sum(1 << i for i in os.sched_getaffinity(0)), "host affinity mismatch")
    return dict(comparisons=count, host_affinity_bytes=rc, host_cpus=bits.bit_count())


def host_checks(library, *, memlock=False, personality=False):
    fn = limits.subject(library)
    addresses = (0, BASE - 1, BASE, BASE + 1, BASE + 3, BASE + 4088, BASE + 4089,
                 BASE + 4092, BASE + 4093, BASE + (1 << 32), MASK)
    lengths = (0, 1, 7, 8, 9, 16, 128, 1 << 29, (1 << 29) + 8, 1 << 31, 0xfffffff8, MASK)
    total = 0
    for high in (0, HIGH):
        for a, b in itertools.product(addresses, repeat=2):
            verify(fn, high | 309, (a, b, MASK))
            total += 1
        for pid, length, at in itertools.product((0, 1, 2, 0xffffffff), lengths, addresses):
            verify(fn, high | 204, (high | pid, high | length, at))
            total += 1
        for nr, policy in itertools.product((146, 147), (*range(16), 0x40000000, MASK)):
            verify(fn, high | nr, (high | policy, MASK, MASK))
            total += 1
    for i in range(4096):
        verify(fn, 204, (0, 8, BASE + i))
        total += 1
    return dict(full_frames=total, linux=linux(fn), retained=limits.host_checks(library, memlock=memlock, personality=personality))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al", "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [
        (309, (BASE + 1, BASE + 5, MASK)), (309, (0, 0, MASK)),
        (HIGH | 309, (1, BASE + 12, MASK)), (309, (BASE + 17, 1, MASK)),
        (309, (BASE + 23, BASE + 24, 0)), (309, (0, BASE + 4092, MASK)),
        (204, (0, 8, BASE + 31)), (204 | HIGH, (HIGH | 1, HIGH | 16, BASE + 41)),
        (204, (0, 1 << 29, BASE + 51)), (204, (2, 0, 0)), (204, (2, 8, 0)),
        (204, (0, 8, BASE + 4089)), (204, (1, 4096, BASE + 4088)),
    ]
    calls.extend((nr, (HIGH | policy, 0, 0)) for nr, policy in
                 itertools.product((146, 147), (0, 1, 2, 3, 4, 5, 6, 7, 8)))
    for i, (nr, args) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx"), (nr, *args), strict=True):
            code.append(f"movabs ${value:#x}, %{reg}")
        offset = 2048 + 8*i
        code.extend(["syscall", f"movq %rax, {BASE + offset:#x}"])
        struct.pack_into("<q", page, offset, model(nr, args, page))
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, qemu, output):
    output = output.resolve()
    result = build(compiler, output)
    result["host"] = host_checks(output / "providers.so")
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
    (output / "cpu-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler, args.qemu, args.output), sort_keys=True))
