#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the lifetime and values of a one-element private semaphore."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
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
import test_disk_init_accounting_ops as tasks
import test_disk_init_mdwe as parent
from test_disk_init_credential_guest import check
from build_disk_init_semaphore import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, CTL, REMOVE, STATE = 64, 66, 0, 119680
PID, VALUE, GETALL, NEGATIVE, ZERO, SET, SETALL = range(11, 18)
MAX, LOW = 32767, 0xffffffff
DIRECT = {*parent.DIRECT, GET, CTL}
LOCAL = {*parent.LOCAL, GET, CTL}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def fixture(path):
    ns = create.sx.namespace(path)
    ns.ctx[STATE - 1:STATE + 17] = b"L" + bytes(16) + b"R"
    return ns


def state(ctx):
    return struct.unpack_from("<4I", ctx, STATE)


def update(ctx, identity, mode, value, pid):
    struct.pack_into("<4I", ctx, STATE, identity, mode, value, pid)


def valid(identity, mode, value, pid):
    if mode == 0:
        return identity <= 1 << 31 and value == pid == 0
    return (identity < 1 << 31 and 512 <= mode < 1024 and value <= MAX
            and (pid == 1 or pid == value == 0))


def apply(ctx, page, nr, args, metadata=None):
    first, second, cmd = (q & LOW for q in args[:3])
    arg = args[3]
    ident, mode, value, pid = state(ctx)
    if not valid(ident, mode, value, pid):
        return -5
    if nr == GET:
        if second > 1:
            return -22
        if first:
            return -95 if cmd & 512 else -2
        if not second:
            return -22
        if mode:
            return -28
        if ident >= 1 << 31:
            return -75
        update(ctx, ident, 512 | (cmd & 511), 0, 0)
        return ident
    if metadata is not None and cmd in metadata.COMMAND_SET:
        return metadata.apply(ctx, page, first, cmd, arg)
    if first >= 1 << 31:
        return -22
    if cmd == SET and arg & LOW > MAX:
        return -34
    if first != ident or not mode:
        return -22
    if cmd == REMOVE:
        update(ctx, ident + 1, 0, 0, 0)
        return 0
    if not PID <= cmd <= SETALL:
        return -95 if cmd in (1, 2, 3, 18, 19, 20) else -22
    if cmd == SET and second:
        return -22
    if not mode & (0o200 if cmd in (SET, SETALL) else 0o400):
        return -13
    if cmd in (GETALL, SETALL):
        if not BASE <= arg <= BASE + 4094:
            return -14
        if cmd == GETALL:
            struct.pack_into("<H", page, arg - BASE, value)
            return 0
        arg, = struct.unpack_from("<H", page, arg - BASE)
    elif second:
        return -22
    if cmd in (SET, SETALL):
        if arg & LOW > MAX:
            return -34
        update(ctx, ident, mode, arg & LOW, 1)
        return 0
    return {PID: pid, VALUE: value, NEGATIVE: 0, ZERO: 0}[cmd]


def frame_check(ns, nr, args, page, expected, ctx, rc):
    frame = frames.registers(TAG | nr, args[:3])
    frame[5] = args[3]
    if len(args) == 5:
        frame[7] = args[4]
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ns.ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "semaphore frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"semaphore {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def syscall(libc, nr, *args):
    result = libc.syscall(nr, *(C.c_ulong(q) for q in args))
    return -C.get_errno() if result == -1 else result


def verify(ns, nr, first, second, third, arg=0, *, item=0, linux=None, metadata=None):
    args = TAG | first, TAG | second, TAG | third, arg
    page = bytearray(frames.PAGE)
    if nr == CTL and third == SETALL and BASE <= arg <= BASE + 4094:
        struct.pack_into("<H", page, arg - BASE, item)
    ctx, expected = bytearray(ns.ctx), page.copy()
    rc = apply(ctx, expected, nr, args, metadata)
    if linux:
        libc, real = linux
        require(nr == CTL and third != REMOVE, "private Linux control only")
        data = C.create_string_buffer(bytes(page), len(page))
        actual_arg = arg
        if third in (GETALL, SETALL) and arg:
            require(BASE <= arg <= BASE + 4094, "Linux array bounds")
            actual_arg = C.addressof(data) + arg - BASE
        got = syscall(libc, CTL, TAG | real, args[1], args[2], actual_arg)
        if third == PID and got == os.getpid():
            got = 1
        require(got == rc and data.raw == expected,
                f"Linux semctl {args} got {got} expected {rc}")
    frame_check(ns, nr, args, page, expected, ctx, rc)
    return rc


@contextmanager
def private_set(ns):
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    real = syscall(libc, GET, 0, 1, 0o600)
    require(real >= 0, "Linux private semaphore unavailable")
    try:
        ident = verify(ns, GET, 0, 1, 0o600)
        require(ident >= 0, "private guest allocation")
        yield ident, (libc, real)
    finally:
        require(syscall(libc, CTL, real, 0, REMOVE, 0) == 0, "remove Linux semaphore")
    require(verify(ns, CTL, ident, 0, REMOVE) == 0, "remove guest semaphore")


def host_checks(library, *, metadata=None, lookup=None):
    ns = fixture(library)
    for mode in range(512):
        ident = verify(ns, GET, 0, 1, mode)
        verify(ns, GET, 0, 1, mode)
        for cmd in range(PID, SETALL + 1):
            arg = BASE + 7 if cmd in (GETALL, SETALL) else 37
            verify(ns, CTL, ident, 0, cmd, arg, item=91)
        verify(ns, CTL, ident, 0, REMOVE)
        verify(ns, CTL, ident, 0, VALUE)
    ident = verify(ns, GET, 0, 1, 0o600)
    for at in range(4097):
        verify(ns, CTL, ident, 1, SETALL, BASE + at, item=at)
        verify(ns, CTL, ident, 1, GETALL, BASE + at)
    for index, cmd, value in itertools.product((0, 1, LOW), range(1, 22), (0, 32767, 32768, MASK)):
        verify(ns, CTL, ident, index, cmd, value, metadata=metadata)
    for key, count, flags in itertools.product((0, 1, LOW), (0, 1, 2, LOW), (0, 512, LOW)):
        if lookup is None:
            verify(ns, GET, key, count, flags)
        else:
            lookup(ns, key, count, flags)
    for raw in ((0, 1, 0, 0), (1, 0, 1, 0), (0, 512, 9, 0), (0, 512, 32768, 1),
                (1 << 31, 0, 0, 0), (LOW, 0, 0, 0)):
        update(ns.ctx, *raw)
        verify(ns, GET, 0, 1, 0o600)
        verify(ns, CTL, 0, 0, VALUE)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = fixture(path)
    with private_set(ns) as (ident, linux):
        for index, cmd in itertools.product((0, 1, LOW), (PID, VALUE, NEGATIVE, ZERO)):
            verify(ns, CTL, ident, index, cmd, linux=linux)
        for val in (0, 1, 256, 32767, 32768, LOW):
            verify(ns, CTL, ident, 0, SET, TAG | val, linux=linux)
            verify(ns, CTL, ident, 0, VALUE, linux=linux)
            verify(ns, CTL, ident, 0, PID, linux=linux)
        for pos, val in itertools.product((0, 1, 7, 1024, 4094), (0, 31, 32767, 32768, 65535)):
            verify(ns, CTL, ident, 7, SETALL, BASE + pos, item=val, linux=linux)
            verify(ns, CTL, ident, 9, GETALL, BASE + pos, linux=linux)
            verify(ns, CTL, ident, 0, VALUE, linux=linux)
        for cmd in (GETALL, SETALL):
            verify(ns, CTL, ident, 0, cmd, 0, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb", "movw $513, 0x600001", "movw $65535, 0x600005"]
    page = bytearray(frames.PAGE)
    struct.pack_into("<H", page, 1, 513)
    struct.pack_into("<H", page, 5, 65535)
    struct.pack_into("<H", page, 4094, 513)
    calls = [
        (GET | TAG, (TAG, TAG | 1, TAG | 0o600), 0), (GET, (0, 1, 0o600), -28),
        (CTL, (0, 0, VALUE, 0), 0), (CTL, (0, 0, PID, 0), 0),
        (CTL, (0, 0, SET, TAG | 37), 0), (CTL, (0, 0, VALUE, 0), 37),
        (CTL, (0, 0, PID, 0), 1), (CTL, (0, 0, SET, 32768), -34),
        (CTL, (0, 0, VALUE, 0), 37), (CTL, (0, 1, SETALL, BASE + 1), 0),
        (CTL, (0, 0, SETALL, BASE + 5), -34), (CTL, (0, 1, GETALL, BASE + 4094), 0),
        (CTL, (0, 0, GETALL, BASE + 4095), -14), (CTL, (0, 0, VALUE, 0), 513),
        (CTL, (0, 0, NEGATIVE, 0), 0), (CTL, (0, 0, ZERO, 0), 0),
        (CTL, (0, 1, VALUE, 0), -22), (CTL, (0, 0, REMOVE, 0), 0),
        (CTL, (0, 0, VALUE, 0), -22), (GET, (0, 1, 0o400), 1),
        (CTL, (1, 0, SET, 1), -13), (CTL, (1, 0, VALUE, 0), 0),
        (CTL, (1, 0, REMOVE, 0), 0), (GET, (0, 0, 0o600), -22),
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
    (output / "semaphore-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
