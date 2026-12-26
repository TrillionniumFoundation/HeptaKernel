#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare atomic semaphore vectors and immediate timeout handling."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from functools import partial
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
import test_disk_init_semaphore as parent
from test_disk_init_credential_guest import check
from build_disk_init_semop import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
OP, TIMED, NOWAIT, UNDO = 65, 220, 0o4000, 0x1000
DIRECT = {*parent.DIRECT, OP, TIMED}
LOCAL = {*parent.LOCAL, OP, TIMED}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def vector(*ops, flags=NOWAIT):
    return [(0, op, flags) for op in ops]


def encoded(items):
    return b"".join(struct.pack("<HhH", *item) for item in items)


def apply(ctx, nr, ident, items, src, count, timeout, adjustment=None):
    if nr == TIMED and timeout == MASK:
        return -14
    if count > 500:
        return -7
    if not count:
        return -22
    if not BASE <= src <= BASE + 4096 - count * 6:
        return -14
    if nr == TIMED and timeout is not None:
        seconds, nano = timeout
        if seconds < 0 or not 0 <= nano < 1000000000:
            return -22
    current, mode, value, pid = parent.state(ctx)
    if not parent.valid(current, mode, value, pid):
        return -5
    if not mode or ident != current:
        return -22
    if any(index for index, _, _ in items):
        return -27
    if not mode & (0o200 if any(op for _, op, _ in items) else 0o400):
        return -13
    if any(flags & UNDO for _, _, flags in items):
        return -95 if adjustment is None else adjustment(ctx, nr, items, timeout)
    for _, op, flags in items:
        if (op == 0 and value) or value + op < 0:
            immediate = flags & NOWAIT or (nr == TIMED and timeout == (0, 0))
            return -11 if immediate else -95
        value += op
        if value > parent.MAX:
            return -34
    parent.update(ctx, ident, mode, value, 1)
    return 0


def verify(ns, nr, ident, items, *, src=BASE + 3, count=None, timeout=None, linux=None, adjustment=None):
    count = len(items) if count is None else count
    page = bytearray(frames.PAGE)
    if BASE <= src <= BASE + 4096 - len(items) * 6:
        at = src - BASE
        data = encoded(items)
        page[at:at + len(data)] = data
    tail = 0
    if timeout == MASK:
        tail = MASK
    elif timeout is not None:
        tail = BASE + 4053
        require(src + 6 * len(items) <= tail, "timeout and vector overlap")
        struct.pack_into("<qq", page, tail - BASE, *timeout)
    ctx = bytearray(ns.ctx)
    rc = apply(ctx, nr, ident, items, src, count, timeout, adjustment)
    args = (TAG | ident, src, TAG | count, tail)
    if linux:
        libc, real = linux
        require(rc != -95 and (count == len(items) or count > 500), "unbounded Linux trial")
        data = C.create_string_buffer(bytes(page), len(page))
        base = C.addressof(data)
        address = src if src in (0, MASK) else base + src - BASE
        clock = tail if tail in (0, MASK) else base + tail - BASE
        got = parent.syscall(libc, nr, TAG | real, address, TAG | count, clock)
        require(got == rc and data.raw == page,
                f"Linux semop {nr} {args} {items[:5]} got {got} expected {rc}")
    parent.frame_check(ns, nr, args, page, page, ctx, rc)
    return rc


def host_checks(library, *, adjustment=None):
    ns = parent.fixture(library)
    trial = partial(verify, ns, adjustment=adjustment)
    for state, initial, nr, flag, op in itertools.product(
            (0, 0o200, 0o400, 0o600), (0, 1, 2, 32767), (OP, TIMED),
            (0, NOWAIT, UNDO, UNDO | NOWAIT), (-32768, -2, -1, 0, 1, 2, 32767)):
        parent.update(ns.ctx, 0, 512 | state, initial, 1)
        trial(nr, 0, vector(op, flags=flag))
        trial(nr, 0, vector(1, op, -1, flags=flag), timeout=(0, 0))
        trial(nr, 0, [(0, op, flag), (1, 0, NOWAIT)])
    parent.update(ns.ctx, 0, 0o1600, 0, 0)
    for offset in range(4097):
        trial(OP, 0, vector(1, -1, 0), src=BASE + offset)
    for ident, count, timeout in itertools.product(
            (0, 1, 0xffffffff), (0, 1, 499, 500, 501, 0xffffffff),
            (None, MASK, (0, 0), (0, -1), (0, 1000000000), (-1, 1), (1, 0))):
        trial(TIMED, ident, vector(*([0] * min(500, count))), count=count, timeout=timeout)
    for mode in (0, 1, 0xffff):
        parent.update(ns.ctx, 0, mode, 0, 0)
        trial(OP, 0, vector(1))
    return dict(frames=ns.calls)


def linux_child(path):
    ns = parent.fixture(path)
    with parent.private_set(ns) as (ident, linux):
        for initial, op, nr in itertools.product(
                (0, 1, 2, 32767), (-32768, -2, -1, 0, 1, 2, 32767), (OP, TIMED)):
            parent.verify(ns, parent.CTL, ident, 0, parent.SET, initial, linux=linux)
            for items in (vector(op), vector(1, op, -1), vector(-1, 0, op),
                          [(0, op, NOWAIT), (1, 0, NOWAIT)]):
                verify(ns, nr, ident, items, linux=linux)
                parent.verify(ns, parent.CTL, ident, 0, parent.VALUE, linux=linux)
        parent.verify(ns, parent.CTL, ident, 0, parent.SET, 0, linux=linux)
        for timeout in (MASK, (0, 0), (0, -1), (-1, 0), (0, 1000000000)):
            verify(ns, TIMED, ident, vector(-1, flags=0), timeout=timeout, linux=linux)
        for nr in (OP, TIMED):
            verify(ns, nr, ident, vector(), linux=linux)
            verify(ns, nr, ident, vector(0), src=0, linux=linux)
            verify(ns, nr, ident, vector(0), count=501, linux=linux)
            verify(ns, nr, ident, vector(*([1, -1] * 250)), linux=linux)
        parent.verify(ns, parent.CTL, ident, 0, parent.PID, linux=linux)
    print(json.dumps(ns.calls))


def workload(*, with_undo=False):
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    payloads = (vector(5), vector(2, -8), vector(-2, 0), vector(-5, 0, 7),
                vector(32767), [(0, -7, 0), (1, 0, 0)], vector(-8, flags=0),
                vector(-7, 0, flags=0), vector(1, flags=UNDO))
    blobs = [encoded(items) for items in payloads] + [bytes(16), struct.pack("<qq", 0, -1)]
    loc = []
    for i, blob in enumerate(blobs):
        at = 3 + i * 32
        loc.append(BASE + at)
        for j in range(0, len(blob), 8):
            value = int.from_bytes(blob[j:j + 8].ljust(8, bytes(1)), "little")
            struct.pack_into("<Q", page, at + j, value)
            code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at + j:#x}"])
    inc, under, fail_zero, good, over, bad_index, blocked, clear, undo, now, invalid = loc
    read = (0, 0, parent.VALUE, 0)
    calls = [
        (parent.GET, (0, 1, 0o600), 0), (OP | TAG, (TAG, inc, TAG | 1), 0),
        (parent.CTL, read, 5), (OP, (0, under, 2), -11), (parent.CTL, read, 5),
        (OP, (0, fail_zero, 2), -11), (parent.CTL, read, 5),
        (OP, (0, good, 3), 0), (parent.CTL, read, 7),
        (OP, (0, over, 1), -34), (OP, (0, bad_index, 2), -27),
        (TIMED, (0, blocked, 1, now), -11), (TIMED, (0, blocked, 1, invalid), -22),
        (OP, (0, blocked, 1), -95), (parent.CTL, read, 7),
        (TIMED, (0, clear, 2, now), 0), (parent.CTL, read, 0),
        (OP, (0, undo, 1), 0 if with_undo else -95), (OP, (0, 0, 1), -14),
        (OP, (0, 0, 501), -7), (TIMED, (0, 0, 501, MASK), -14),
        (parent.CTL, (0, 0, parent.PID, 0), 1), (parent.CTL, (0, 0, 0, 0), 0),
        (OP, (0, inc, 1), -22),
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
    (output / "semop-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
