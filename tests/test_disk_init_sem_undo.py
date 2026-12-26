#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check atomic SEM_UNDO adjustments, cancellation and list release."""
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
import test_disk_init_semaphore as sem
import test_disk_init_semop as parent
import test_disk_init_private_resources as private
from test_disk_init_credential_guest import check
from build_disk_init_sem_undo import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
ADJUST = 122750
FLAGGED = parent.UNDO | parent.NOWAIT
DIRECT, LOCAL, OPTIONS, COMMANDS = parent.DIRECT, parent.LOCAL, parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def get(ctx):
    return struct.unpack_from("<h", ctx, ADJUST)[0]


def save(ctx, value):
    struct.pack_into("<h", ctx, ADJUST, value)


def apply(ctx, nr, items, timeout):
    ident, mode, value, _ = sem.state(ctx)
    adjustment = get(ctx)
    for _, op, flags in items:
        if value + op < 0 or (op == 0 and value):
            immediate = flags & parent.NOWAIT or (nr == parent.TIMED and timeout == (0, 0))
            return -11 if immediate else -95
        value += op
        if flags & parent.UNDO:
            adjustment -= op
        if value > sem.MAX or not -32768 <= adjustment <= sem.MAX:
            return -34
    sem.update(ctx, ident, mode, value, 1)
    save(ctx, adjustment)
    return 0


def transact(ns, items, *, linux=None):
    ctx = bytearray(ns.ctx)
    page = bytearray(frames.PAGE)
    data = parent.encoded(items)
    page[3:3 + len(data)] = data
    rc = apply(ctx, parent.OP, items, None)
    ident = sem.state(ctx)[0]
    args = TAG | ident, BASE + 3, TAG | len(items), MASK
    if linux:
        lib, real = linux
        require(all(flags & parent.NOWAIT for _, _, flags in items), "Linux would wait")
        ops = C.create_string_buffer(data, len(data))
        got = sem.syscall(lib, parent.OP, real, C.addressof(ops), len(items))
        require(got == rc, f"Linux undo vector {items} got {got} expected {rc}")
    sem.frame_check(ns, parent.OP, args, page, page, ctx, rc)


def release(ns, flags=private.SYSVSEM, *, linux=None):
    ctx = bytearray(ns.ctx)
    rc = -22 if flags & ~private.PRIVATE else 0
    if not rc and flags & private.SYSVSEM and get(ctx):
        ident, mode, value, pid = sem.state(ctx)
        if not mode or not sem.valid(ident, mode, value, pid):
            rc = -5
        else:
            total = min(sem.MAX, max(0, value + get(ctx)))
            sem.update(ctx, ident, mode, total, 1)
            save(ctx, 0)
    if linux:
        lib, _ = linux
        got = sem.syscall(lib, private.UNSHARE, flags)
        require(got == rc, f"Linux unshare {flags} got {got} expected {rc}")
    sem.frame_check(ns, private.UNSHARE, (flags, 0, 0, 0), frames.PAGE, frames.PAGE, ctx, rc)


def control(ns, command, value, *, linux=None):
    ctx = bytearray(ns.ctx)
    ident = sem.state(ctx)[0]
    page = bytearray(frames.PAGE)
    array = command == sem.SETALL
    arg = BASE + 7 if array else value
    if array:
        struct.pack_into("<H", page, 7, value)
    args = TAG | ident, 0, TAG | command, arg
    rc = sem.apply(ctx, page, sem.CTL, args)
    if not rc:
        save(ctx, 0)
    if linux:
        lib, real = linux
        require(command in (sem.SET, sem.SETALL), "Linux control")
        item = C.c_ushort(value)
        data = C.addressof(item) if array else value
        got = sem.syscall(lib, sem.CTL, real, 0, command, data)
        require(got == rc, f"Linux control got {got} expected {rc}")
    sem.frame_check(ns, sem.CTL, args, page, page, ctx, rc)


def fixture(path):
    ns = sem.fixture(path)
    ns.ctx[ADJUST - 1:ADJUST + 3] = b"X\0\0Y"
    return ns


def host_checks(path):
    ns = fixture(path)
    for start, adjustment in itertools.product((0, 1, 117, 32766, 32767), range(-32768, 32768, 127)):
        sem.update(ns.ctx, 0, 0o1600, start, 1)
        save(ns.ctx, adjustment)
        release(ns)
    for start, adjustment, op in itertools.product(
            (0, 1, 117, 32766, 32767), (-32768, -32767, -1, 0, 1, 32766, 32767),
            (-32768, -32767, -1, 0, 1, 2, 32767)):
        sem.update(ns.ctx, 0, 0o1600, start, 1)
        save(ns.ctx, adjustment)
        transact(ns, parent.vector(op, 1, -2, flags=FLAGGED))
        transact(ns, [(0, op, FLAGGED), (0, -2, parent.NOWAIT)])
        release(ns, private.FS)
        release(ns, private.SYSVSEM | 1)
        release(ns, private.PRIVATE)
    for command, value in itertools.product((sem.SET, sem.SETALL, sem.REMOVE), (0, 2, 32768)):
        sem.update(ns.ctx, 0, 0o1600, 101, 1)
        save(ns.ctx, -7)
        control(ns, command, value)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = fixture(path)
    with sem.private_set(ns) as (ident, linux):
        cases = ((0, 5, -3), (10, -7, 2), (0, 2, -2), (32767, -32767, 32767),
                 (7, -6, 32766), (4, 1, -5))
        for initial, tracked, plain in cases:
            control(ns, sem.SET, initial, linux=linux)
            transact(ns, [(0, tracked, FLAGGED), (0, plain, parent.NOWAIT)], linux=linux)
            release(ns, private.FS, linux=linux)
            sem.verify(ns, sem.CTL, ident, 0, sem.VALUE, linux=linux)
            release(ns, linux=linux)
            sem.verify(ns, sem.CTL, ident, 0, sem.VALUE, linux=linux)
            release(ns, linux=linux)
        for command in (sem.SET, sem.SETALL):
            control(ns, sem.SET, 0, linux=linux)
            transact(ns, parent.vector(5, flags=FLAGGED), linux=linux)
            control(ns, command, 43, linux=linux)
            release(ns, linux=linux)
            sem.verify(ns, sem.CTL, ident, 0, sem.VALUE, linux=linux)
        control(ns, sem.SET, 32767, linux=linux)
        transact(ns, [(0, -32767, FLAGGED), (0, 1, parent.NOWAIT)], linux=linux)
        transact(ns, parent.vector(-1, flags=FLAGGED), linux=linux)
        sem.verify(ns, sem.CTL, ident, 0, sem.VALUE, linux=linux)
        release(ns, linux=linux)
        sem.verify(ns, sem.CTL, ident, 0, sem.VALUE, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    payloads = ([(0, 5, FLAGGED), (0, -3, parent.NOWAIT)],
                parent.vector(-7, flags=FLAGGED), parent.vector(1, -9, flags=FLAGGED),
                parent.vector(5, flags=FLAGGED), parent.vector(2, flags=FLAGGED))
    loc = []
    for i, items in enumerate(payloads):
        blob = parent.encoded(items)
        at = 3 + i * 32
        loc.append(BASE + at)
        for j in range(0, len(blob), 8):
            value = int.from_bytes(blob[j:j + 8].ljust(8, bytes(1)), "little")
            struct.pack_into("<Q", page, at + j, value)
            code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at + j:#x}"])
    clamp, take, fail, plus, inc = loc
    read = (0, 0, sem.VALUE, 0)
    reset = (private.UNSHARE, (private.SYSVSEM,), 0)
    calls = [
        (sem.GET, (0, 1, 0o600), 0), (parent.OP, (0, clamp, 2), 0),
        (sem.CTL, read, 2), reset, (sem.CTL, read, 0),
        (sem.CTL, (0, 0, sem.SET, 10), 0), (parent.OP, (0, take, 1), 0),
        (parent.OP, (0, fail, 2), -11), (sem.CTL, read, 3),
        (private.UNSHARE, (private.FS,), 0), (sem.CTL, read, 3), reset,
        (sem.CTL, read, 10), (parent.TIMED, (0, plus, 1, 0), 0),
        (sem.CTL, (0, 0, sem.SET, 4), 0), reset, (sem.CTL, read, 4),
        (parent.OP, (0, inc, 1), 0), (sem.CTL, (0, 0, sem.REMOVE, 0), 0),
        (sem.GET, (0, 1, 0o600), 1), reset, (sem.CTL, (1, 0, sem.VALUE, 0), 0),
        (sem.CTL, (1, 0, sem.REMOVE, 0), 0),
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
    (output / "sem_undo-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
