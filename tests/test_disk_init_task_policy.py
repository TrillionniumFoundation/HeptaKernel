#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Linux prctl task preferences and argument checking."""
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
import test_disk_init_memory_seal as parent
from test_disk_init_credential_guest import check
from build_disk_init_task_policy import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
PRCTL = 157
GET_DUMP, SET_DUMP, GET_TIMING, SET_TIMING = 3, 4, 13, 14
SET_SLACK, GET_SLACK, SET_THP, GET_THP = 29, 30, 41, 42
SLACK, DUMP, THP = 122424, 122747, 122748
DEFAULT_SLACK = 50000
COMMANDS = {GET_DUMP, SET_DUMP, GET_TIMING, SET_TIMING, SET_SLACK, GET_SLACK, SET_THP, GET_THP}
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS = {*parent.OPTIONS, *COMMANDS}
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def apply(ctx, option, value, flags, a4, a5):
    if option in (GET_DUMP, SET_DUMP):
        if ctx[DUMP] not in (0, 1):
            return -5
        if option == GET_DUMP:
            return 1 - ctx[DUMP]
        if value > 1:
            return -22
        ctx[DUMP] = 1 - value
    elif option == SET_TIMING:
        if value:
            return -22
    elif option == SET_SLACK:
        struct.pack_into("<Q", ctx, SLACK, value)
    elif option == GET_SLACK:
        current, = struct.unpack_from("<Q", ctx, SLACK)
        return current or DEFAULT_SLACK
    elif option in (SET_THP, GET_THP):
        if ctx[THP] not in (0, 1, 3):
            return -5
        if a4 or a5:
            return -22
        if option == GET_THP:
            return -22 if flags or value else ctx[THP]
        if flags not in (0, 2) or (flags and not value):
            return -22
        ctx[THP] = (1 | flags) if value else 0
    return 0


def verify(ns, option, value=0, flags=0, a4=0, a5=0, *, linux=None):
    args = TAG | option, value, flags, a4, a5
    frame = frames.registers(TAG | PRCTL, args[:3])
    frame[5], frame[7] = args[3:]
    ctx = bytearray(ns.ctx)
    status, raw, user, actual = frames.invoke(ns.fn, frame, bytes(ctx))
    rc = apply(ctx, option, value, flags, a4, a5)
    if linux:
        libc, default = linux
        result = libc.syscall(PRCTL, *(C.c_ulong(q) for q in args))
        got = -C.get_errno() if result == -1 else result
        want = rc
        if option == GET_SLACK and not any(ctx[SLACK:SLACK + 8]):
            want = default
        require((got & MASK) == (want & MASK),
                f"Linux prctl {args} got {got} expected {want}")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    require(status == 0 and raw == struct.pack("<20Q", *frame)
            and user == frames.PAGE and actual == ctx,
            f"prctl {args} expected {rc} got {struct.unpack_from('<q', raw, 112)[0]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def fixture(path):
    ns = create.sx.namespace(path)
    ns.ctx[SLACK - 1:SLACK + 9] = b"A" + bytes(8) + b"B"
    ns.ctx[DUMP - 1:THP + 2] = b"X\0\0Y"
    return ns


def host_checks(library):
    ns = fixture(library)
    for dump, thp in itertools.product((0, 1, 2, 255), (0, 1, 2, 3, 4, 255)):
        ns.ctx[DUMP], ns.ctx[THP] = dump, thp
        for option, value, flags in itertools.product(
                sorted(COMMANDS), (0, 1, 2, 3, 37, TAG, MASK), (0, 1, 2, 4, TAG, MASK)):
            verify(ns, option, value, flags)
    for value in range(1024):
        verify(ns, SET_SLACK, value)
        verify(ns, GET_SLACK)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    require(libc.syscall(PRCTL, SET_SLACK, C.c_ulong(0), 0, 0, 0) == 0, "reset timer slack")
    default = libc.syscall(PRCTL, GET_SLACK, 0, 0, 0, 0)
    require(default > 0, "Linux default timer slack")
    linux = libc, default
    for setter, getter in ((SET_DUMP, GET_DUMP), (SET_TIMING, GET_TIMING),
                            (SET_SLACK, GET_SLACK), (SET_THP, GET_THP)):
        for value, flags, a4, a5 in itertools.product(
                (0, 1, 2, 3, 1000, 1 << 32, (1 << 63) - 1), (0, 1, 2, TAG), (0, 1), (0, 1)):
            verify(ns, setter, value, flags, a4, a5, linux=linux)
            verify(ns, getter, value, flags, a4, a5, linux=linux)
            verify(ns, getter, linux=linux)
        verify(ns, setter, 0, linux=linux)
        verify(ns, getter, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    checks = [
        ((GET_DUMP,), 1), ((SET_DUMP, 0), 0), ((GET_DUMP,), 0),
        ((SET_DUMP, 2), -22), ((GET_DUMP,), 0), ((SET_DUMP, 1), 0), ((GET_DUMP,), 1),
        ((GET_TIMING,), 0), ((SET_TIMING, 1), -22), ((SET_TIMING, 0), 0),
        ((GET_SLACK,), DEFAULT_SLACK), ((SET_SLACK, 1 << 36), 0),
        ((GET_SLACK,), 1 << 36), ((SET_SLACK, 1234), 0), ((GET_SLACK,), 1234),
        ((SET_SLACK, 0), 0), ((GET_SLACK,), DEFAULT_SLACK),
        ((GET_THP,), 0), ((SET_THP, 1, 2), 0), ((GET_THP,), 3),
        ((SET_THP, 0, 2), -22), ((GET_THP,), 3), ((GET_THP, 0, 0, 0, 1), -22),
        ((SET_THP, TAG), 0), ((GET_THP,), 1), ((SET_THP, 0), 0), ((GET_THP,), 0),
    ]
    calls = [(TAG | PRCTL, (TAG | args[0], *args[1:], *([0] * (5 - len(args)))), rc)
             for args, rc in checks]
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
    (output / "task_policy-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
