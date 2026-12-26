#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare disarmed Linux interval timers, old values and cancellation."""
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
import test_disk_init_membarrier as barriers
from test_disk_init_credential_guest import check
from build_disk_init_itimer import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, ALARM, SET = 36, 37, 38
REAL, VIRTUAL, PROF = 0, 1, 2
STATE = {VIRTUAL: 122800, PROF: 122808}
MAXIMUM = (9223372036, 854775)
DIRECT = {*barriers.DIRECT, GET, ALARM, SET}
OPTIONS = barriers.OPTIONS
abi_checks = barriers.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def verify(ns, nr, which, ptr=MASK, previous=MASK, setting=None, linux=None):
    args = (which, ptr, previous)
    kind = which & 0xffffffff
    page = bytearray(frames.PAGE)
    if setting is not None:
        struct.pack_into("<4Q", page, ptr - BASE, *setting)
    expected = page.copy()
    update = nr == SET
    output = previous if update else ptr
    slot = STATE.get(kind)
    packed = struct.unpack_from("<Q", ns.ctx, slot)[0] if slot else 0
    old = divmod(packed, 1 << 20)
    after = None
    if nr == ALARM:
        rc = -95 if kind else 0
    elif update and ptr and not BASE <= ptr <= BASE + 4064:
        rc = -14
    else:
        new = struct.unpack_from("<4Q", page, ptr - BASE) if update and ptr else (0,) * 4
        sec, usec, arm_sec, arm_usec = new
        if kind > PROF or max(sec, arm_sec) >= 1 << 63 or max(usec, arm_usec) >= 1000000:
            rc = -22
        elif arm_sec or arm_usec:
            rc = -95
        elif old[1] >= 1000000 or (old[0] >= MAXIMUM[0] and old != MAXIMUM):
            rc = -5
        else:
            if update and slot:
                if sec >= MAXIMUM[0]:
                    sec, usec = MAXIMUM
                after = (sec << 20) | usec
            if update and output == 0:
                rc = 0
            elif BASE <= output < BASE + 4096:
                length = min(32, BASE + 4096 - output)
                pos = output - BASE
                expected[pos:pos + length] = struct.pack("<4Q", *old, 0, 0)[:length]
                rc = 0 if length == 32 else -14
            else:
                rc = -14
    if linux:
        require(rc not in (-95, -5), "comparison excludes arming and corrupt state")
        data = C.create_string_buffer(bytes(page), len(page))

        def translated(value):
            if BASE <= value <= BASE + 4064:
                return C.addressof(data) + value - BASE
            require(value in (0, MASK), "invalid differential pointer")
            return value

        result = linux.syscall(nr, C.c_ulong(which), C.c_ulong(translated(ptr)),
                               C.c_ulong(translated(previous)))
        got = -C.get_errno() if result == -1 else result
        require(got == rc and data.raw == expected,
                f"Linux timer {nr} {args} {setting} rc {got} expected {rc}")
    frame = frames.registers(TAG | nr, args)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "itimer frame rejected")
    if after is not None:
        struct.pack_into("<Q", ctx, slot, after)
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"itimer {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for kind in (REAL, VIRTUAL, PROF):
        verify(ns, SET, kind, BASE, 0, (12, 345678, 0, 0))
        for offset in range(kind, 4097, 3):
            verify(ns, GET, TAG | kind, BASE + offset)
        for offset in range(4032, 4098):
            verify(ns, GET, kind, BASE + offset)
            verify(ns, SET, kind, BASE + 107, BASE + offset, (offset, 773, 0, 0))
            verify(ns, SET, kind, BASE + offset, BASE)
        for when in ((1, 0), (0, 1), (0, 999999), (MASK, 0), (0, MASK)):
            verify(ns, SET, kind, BASE, BASE + 8, (543, 456, *when))
    for seconds in (0, 1, MASK, TAG, 0x80000000):
        verify(ns, ALARM, seconds)
    for kind, packed in itertools.product(STATE, (1000000, MAXIMUM[0] << 20, MASK)):
        struct.pack_into("<Q", ns.ctx, STATE[kind], packed)
        verify(ns, GET, kind, BASE)
        verify(ns, SET, kind, 0, BASE)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    examples = ((0, 0, 0, 0), (0, 1, 0, 0), (33, 999999, 0, 0),
                (MAXIMUM[0] - 1, 999999, 0, 0), (MAXIMUM[0], 0, 0, 0),
                ((1 << 63) - 1, 555, 0, 0), (MASK, 0, 0, 0), (0, 1000000, 0, 0),
                (0, 0, MASK, 0), (0, 0, 0, 1000000))
    for kind in (REAL, VIRTUAL, PROF, 3, 0xffffffff):
        for settings, out in itertools.product(examples, (0, BASE + 51, BASE + 54, BASE + 4064, MASK)):
            verify(ns, SET, TAG | kind, BASE + 51, out, settings, linux)
            verify(ns, GET, TAG | kind, BASE + 87, linux=linux)
        for ptr in (0, MASK):
            verify(ns, SET, kind, ptr, BASE, linux=linux)
            verify(ns, GET, kind, ptr, linux=linux)
        verify(ns, GET, kind, BASE, linux=linux)
    verify(ns, ALARM, 0, linux=linux)
    verify(ns, ALARM, TAG, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    a, b, invalid, active, large = (BASE + n for n in (3, 64, 139, 201, 273))
    for address, values in ((a, (7, 345, 0, 0)), (b, (0, 999999, 0, 0)),
                            (invalid, (0, 1000000, 0, 0)), (active, (0, 0, 1, 0)),
                            (large, (1 << 51, 120, 0, 0))):
        for j, value in enumerate(values):
            code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {address + j * 8:#x}"])
        struct.pack_into("<4Q", page, address - BASE, *values)
    calls = [(GET, (REAL, BASE + 400), 0), (SET, (REAL, a, 0), 0),
             (GET, (REAL, BASE + 450), 0), (ALARM, (0,), 0), (ALARM, (2,), -95),
             (SET | TAG, (VIRTUAL | TAG, a, BASE + 500), 0),
             (SET, (PROF, b, 0), 0), (GET, (VIRTUAL, BASE + 551), 0),
             (SET, (VIRTUAL, invalid, 0), -22), (SET, (VIRTUAL, active, 0), -95),
             (SET, (VIRTUAL, large, MASK), -14), (GET, (VIRTUAL, BASE + 601), 0),
             (SET, (PROF, a, a), 0), (GET, (PROF, BASE + 650), 0),
             (SET, (PROF, 0, BASE + 700), 0), (GET, (PROF, BASE + 750), 0),
             (SET, (VIRTUAL, BASE + 4065, 0), -14), (GET, (VIRTUAL, BASE + 4083), -14),
             (GET, (5, MASK), -22), (SET, (5, MASK, 0), -14), (GET, (REAL, 0), -14)]
    for at, fields in ((400, (0, 0)), (450, (0, 0)), (500, (0, 0)), (551, (7, 345)),
                       (601, MAXIMUM), (3, (0, 999999)), (650, (7, 345)), (700, (7, 345)),
                       (750, (0, 0))):
        struct.pack_into("<4Q", page, at, *fields, 0, 0)
    page[4083:] = struct.pack("<QQ", *MAXIMUM)[:13]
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
    (output / "itimer-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
