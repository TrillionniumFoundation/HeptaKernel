#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare memory deny-write-execute state, locking and permission checks."""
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
import test_disk_init_private_resources as parent
import test_disk_init_memory_seal as memory
from test_disk_init_credential_guest import check
from build_disk_init_mdwe import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
PRCTL, SET, GET = 157, 65, 66
STATE = 122749
COMMANDS = {*parent.COMMANDS, SET, GET}
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS = {*parent.OPTIONS, SET, GET}
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def apply(ctx, nr, args):
    current = ctx[STATE]
    if nr == PRCTL:
        option, value, flags, a4, a5 = args
        read = option & 0xffffffff == GET
        if flags or a4 or a5 or (read and value) or value not in (0, 1, 3):
            return -22
        if current not in (0, 1, 3):
            return -5
        if read:
            return current
        if current and current != value:
            return -1
        ctx[STATE] = value
        return 0
    addr, length, prot, key = args[:4]
    sealed = ctx[memory.STATE]
    rc = memory.oracle(nr, addr, length, prot, key, sealed)
    if nr == memory.SEAL:
        if length and rc == 0:
            ctx[memory.STATE] = 1
        return rc
    rounded = (length + 4095) // 4096 * 4096
    if (addr == BASE and length and addr + rounded <= MASK and prot < 16 and prot & 4
            and (nr == memory.PROTECT or key & 0xffffffff == 0xffffffff)):
        if current not in (0, 1, 3):
            return -5
        if current:
            return -13
    return rc


def verify(ns, nr, *params, linux=None):
    args = (*params, *([0] * (5 - len(params))))
    frame = frames.registers(TAG | nr, args[:3])
    frame[5], frame[7] = args[3:]
    ctx = bytearray(ns.ctx)
    status, raw, user, actual = frames.invoke(ns.fn, frame, bytes(ctx))
    rc = apply(ctx, nr, args)
    if linux:
        libc, target = linux
        real = args if nr == PRCTL else (target, *args[1:])
        result = libc.syscall(nr, *(C.c_ulong(q) for q in real))
        got = -C.get_errno() if result == -1 else result
        require(got == rc, f"Linux {nr} {args} got {got} expected {rc}")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    require(status == 0 and raw == struct.pack("<20Q", *frame)
            and user == frames.PAGE and actual == ctx,
            f"MDWE {nr} {args} wanted {rc} got {struct.unpack_from('<q', raw, 112)[0]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def fixture(path):
    ns = create.sx.namespace(path)
    ns.ctx[STATE - 1:STATE + 2] = b"L\0R"
    ns.ctx[memory.STATE] = 0
    return ns


def host_checks(library):
    ns = fixture(library)
    for state, option, value, tail in itertools.product(
            (0, 1, 2, 3, 4, 255), (SET, GET), (*range(6), TAG, MASK),
            itertools.product((0, 1, TAG), repeat=3)):
        ns.ctx[STATE] = state
        verify(ns, PRCTL, TAG | option, value, *tail)
    for state, sealed, length, prot in itertools.product(
            (0, 1, 2, 3, 255), (0, 1), (0, 1, 4096, 4097, MASK), range(32)):
        ns.ctx[STATE], ns.ctx[memory.STATE] = state, sealed
        verify(ns, memory.PROTECT, BASE, length, prot)
        verify(ns, memory.KEYED, BASE, length, prot, MASK)
        verify(ns, memory.KEYED, BASE, length, prot, 12)
    return dict(frames=ns.calls)


def linux_mode(path, policy):
    ns = fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    target = libc.syscall(9, None, C.c_ulong(4096), 3, 0x22, -1, C.c_ulong(0))
    require(target > 0, "private mapping")
    linux = (libc, target)
    verify(ns, PRCTL, GET, linux=linux)
    verify(ns, PRCTL, SET, policy, linux=linux)
    verify(ns, PRCTL, GET, linux=linux)
    for option, value, args in itertools.product(
            (SET, GET), (0, 1, 2, 3, 4, TAG, MASK), itertools.product((0, 1), repeat=3)):
        verify(ns, PRCTL, TAG | option, value, *args, linux=linux)
    # Both modes must refuse execution permission on this data page.
    for sealed in (False, True):
        if sealed:
            verify(ns, memory.SEAL, BASE, 4096, 0, linux=linux)
        for length, prot in itertools.product((1, 4095, 4096), (3, 4, 5, 6, 7, 16)):
            verify(ns, memory.PROTECT, BASE, length, prot, linux=linux)
            verify(ns, memory.KEYED, BASE, length, prot, MASK, linux=linux)
        verify(ns, PRCTL, GET, linux=linux)
    print(json.dumps(ns.calls))


def linux_child(path):
    # Each independent child can enable its irreversible policy once.
    counts = [json.loads(subprocess.check_output(
        [sys.executable, "-I", "-S", "-B", __file__, "--linux-mode", path, str(policy)],
        timeout=65)) for policy in (1, 3)]
    print(json.dumps(sum(counts)))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [
        (PRCTL, (GET, 0, 0, 0, 0), 0), (PRCTL, (SET, 2, 0, 0, 0), -22),
        (PRCTL, (SET, 1, 0, 1, 0), -22), (PRCTL, (GET, 0, 0, 0, 0), 0),
        (memory.PROTECT, (BASE, 4096, 5), -95),
        (PRCTL | TAG, (TAG | SET, 3, 0, 0, 0), 0), (PRCTL, (GET, 0, 0, 0, 0), 3),
        (PRCTL, (SET, 0, 0, 0, 0), -1), (PRCTL, (SET, 1, 0, 0, 0), -1),
        (PRCTL, (SET, 3, 0, 0, 0), 0), (PRCTL, (GET, 1, 0, 0, 0), -22),
        (memory.PROTECT, (BASE, 4096, 3), 0), (memory.PROTECT, (BASE, 4096, 5), -13),
        (memory.KEYED, (BASE, 1, 7, MASK), -13), (memory.KEYED, (BASE, 1, 7, 8), -22),
        (memory.SEAL, (BASE, 1, 0), 0), (memory.PROTECT, (BASE, 4096, 3), -1),
        (memory.PROTECT, (BASE, 4096, 7), -13), (PRCTL, (GET, 0, 0, 0, 0), 3),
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
    (output / "mdwe-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--linux-mode":
        linux_mode(Path(sys.argv[2]), int(sys.argv[3]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))
