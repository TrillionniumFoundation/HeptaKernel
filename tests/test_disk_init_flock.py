#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise whole-file locks, nonblocking conversion and descriptor lifetime."""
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
from build_disk_init_flock import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
LOCKS = 119504
GRAPH = 70112


def fixture(ns, case, left, right):
    ns.ctx[GRAPH:frames.SAVED] = case.buffers()[2]
    ns.ctx[LOCKS - 8:LOCKS] = b"previous"
    ns.ctx[LOCKS + 64:LOCKS + 72] = b"adjacent"
    struct.pack_into("<8Q", ns.ctx, LOCKS, 0, left, 0, 0, 0, 0, right, 0)


def transition(fd, operation, same, shared, left, right):
    command = operation & ~4
    if command not in (1, 2, 8):
        return -22, left, right
    if fd not in (0, 1, 5, 7):
        return -9, left, right
    states = [left, right]
    chosen = 0 if shared or fd in (0, 7) else 1
    another = states[1 - chosen] if same else 0
    value = 0 if command == 8 else command
    conflict = another and value and (another == 2 or value == 2)
    if conflict and not operation & 4:
        return -95, left, right
    states[chosen] = 0 if conflict else value
    return (-11 if conflict else 0), *states


def verify(ns, fd, op, rc, left=None, right=None):
    frame = frames.registers(TAG | 73, (TAG | fd, TAG | op, MASK))
    expected = bytearray(ns.ctx)
    status, raw, page, state = frames.invoke(ns.fn, frame, bytes(expected))
    struct.pack_into("<18Q", expected, frames.SAVED, *(frame[i] for i in dirs.task.REGISTERS),
                     1, rc & MASK)
    frame[14] = rc & MASK
    if left is not None:
        struct.pack_into("<Q", expected, LOCKS + 8, left)
        struct.pack_into("<Q", expected, LOCKS + 48, right)
    require(status == 0 and raw == struct.pack("<20Q", *frame) and page == frames.PAGE
            and state == expected, f"flock fd {fd} op {op} expected {rc} {left} {right}")
    ns.ctx[:] = state
    ns.calls += 1


def host_checks(path):
    ns = sx.namespace(path)
    for same, shared in ((False, False), (True, False), (True, True)):
        for left, right in itertools.product(range(3), repeat=2):
            if shared and right or same and left and right and max(left, right) == 2:
                continue
            for reverse in (False, True):
                case = sx.Case(same=same, shared=shared, reverse=reverse)
                for fd, op in itertools.product((0, 1, 5, 7, 6, 8, MASK), range(16)):
                    fixture(ns, case, left, right)
                    verify(ns, fd, op, *transition(fd, op, same, shared, left, right))
    for left, right in ((1, 2), (2, 1), (2, 2), (3, 0), (0, MASK)):
        fixture(ns, sx.Case(same=True), left, right)
        verify(ns, 0, 6, -5)
    for pos in (GRAPH + 40, GRAPH + 272, GRAPH + 8992, GRAPH + 9008, LOCKS, LOCKS + 56):
        fixture(ns, sx.Case(), 2, 0)
        ns.ctx[pos] ^= 255
        verify(ns, 0, 6, -5)
    fixture(ns, sx.Case(same=True), 2, 0)
    for op, args, result, expected in (
            (3, (0,), 0, 2), (3, (0,), -9, 2), (436, (7, 7, 4), 0, 2),
            (33, (1, 7), 7, 0), (3, (7,), 0, 0)):
        frame = frames.registers(op, [*args, *([0] * (3 - len(args)))])
        status, raw, page, state = frames.invoke(ns.fn, frame, bytes(ns.ctx))
        frame[14] = result & MASK
        tail = bytearray(ns.ctx[LOCKS - 8:LOCKS + 72])
        struct.pack_into("<Q", tail, 16, expected)
        require(status == 0 and raw == struct.pack("<20Q", *frame) and page == frames.PAGE
                and state[LOCKS - 8:LOCKS + 72] == tail, f"flock lifecycle {op} {args}")
        ns.ctx[:] = state
        ns.calls += 1
    verify(ns, 5, 6, 0, 0, 2)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        for same in (True, False):
            first = Path(root) / "one"
            second = first if same else Path(root) / "two"
            first.touch()
            second.touch()
            with first.open("rb") as a, second.open("rb") as b:
                x, y = os.dup(a.fileno()), os.dup(b.fileno())
                try:
                    fds = {0: a.fileno(), 7: x, 1: b.fileno(), 5: y}
                    for sequence in itertools.product((5, 6, 12), repeat=4):
                        for value in (a.fileno(), b.fileno()):
                            require(linux.syscall(73, value, 8) == 0, "Linux unlock")
                        fixture(ns, sx.Case(same=same, omode=1), 0, 0)
                        left = right = 0
                        # The last acquisition exposes a dropped SH lock after a failed upgrade.
                        ops = (*sequence, 6)
                        for fd, op in zip((0, 1, 7, 5, 1), ops, strict=True):
                            rc, left, right = transition(fd, op, same, False, left, right)
                            actual = linux.syscall(73, C.c_ulong(TAG | fds[fd]), C.c_ulong(TAG | op))
                            result = -C.get_errno() if actual == -1 else actual
                            require(result == rc, f"Linux flock {same} {ops} {fd}: {result}")
                            verify(ns, fd, op, result, left, right)
                finally:
                    os.close(x)
                    os.close(y)
        for op in range(16):
            result = linux.syscall(73, -1, op)
            rc = -9 if op & ~4 in (1, 2, 8) else -22
            require(result == -1 and -C.get_errno() == rc, "Linux error order")
            verify(ns, MASK, op, rc)
    print(ns.calls)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b = BASE, BASE + 8
    calls = [
        (2, (a, 0, 0), 0),
        (2, (a, 0, 0), 1),
        (32, (0,), 2),
        (73 | TAG, (0 | TAG, 5 | TAG), 0),
        (73, (1, 5), 0),
        (73, (2, 6), -11),
        (73, (1, 6), 0),
        (73, (0, 5), -11),
        (73, (2, 1), -95),
        (17, (0, BASE + 71, 6, 0), 6),
        (73, (1, 8), 0),
        (73, (2, 2), 0),
        (3, (0,), 0),
        (73, (1, 6), -11),
        (33, (1, 2), 2),
        (2, (a, 0, 0), 0),
        (73, (0, 6), 0),
        (73, (2, 6), -11),
        (292, (1, 0, 0x80000), 0),
        (2, (a, 0, 0), 3),
        (73, (3, 5), 0),
        (73, (1, 6), -11),
        (436, (3, 3, 4), 0),
        (73, (0, 6), -11),
        (436, (3, 3, 0), 0),
        (73, (1, 6), 0),
        (2, (b, 0, 0), 3),
        (73, (3, 6), 0),
        (2, (a, 0, 0), 4),
        (73, (4, 6), -11),
        (87, (a,), 0),
        (73, (4, 5), -11),
        (73, (0, 8), 0),
        (73, (4, 5), 0),
        (73, (3, 12), 0),
        (73, (8, 6), -9),
        (73, (8, 3), -22),
        (436, (0, 4, 0), 0),
        (85, (a, 0o600), 0),
        (73, (0, 6), 0),
        (3, (0,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[71:77] = b"Alpha\n"
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=60)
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
    (output / "flock-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
