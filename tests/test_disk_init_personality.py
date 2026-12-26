#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux personality transitions and uname projections."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import re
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
import test_disk_init_sysfs as filesystems
from test_disk_init_credential_guest import check
from build_disk_init_personality import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
PERSONALITY, UNAME, STATE = 135, 63, 122784
LINUX32, UNAME26, QUERY = 8, 1 << 17, 0xffffffff
MODES = (0, LINUX32, UNAME26, LINUX32 | UNAME26)
DIRECT = {*filesystems.DIRECT, PERSONALITY, UNAME}
OPTIONS = filesystems.OPTIONS
abi_checks = filesystems.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def record(mode):
    release = b"2.6.63-hepta" if mode & UNAME26 else b"7.3.4-hepta"
    arch = b"i686" if mode & LINUX32 else b"x86_64"
    fields = (b"Linux", b"hepta", release, b"#1 HeptaKernel HIA", arch, b"(none)")
    return b"".join(value.ljust(65, bytes(1)) for value in fields)


def verify(ns, nr, value, linux=None):
    old, = struct.unpack_from("<Q", ns.ctx, STATE)
    page = frames.PAGE
    expected = bytearray(page)
    args = (value, MASK, MASK)
    after = None
    if old not in MODES:
        rc = -5
    elif nr == PERSONALITY:
        command = value & QUERY
        if command == QUERY:
            rc = old
        elif command in MODES:
            after, rc = command, old
        else:
            rc = -95
    elif BASE <= value <= BASE + 3706:
        expected[value - BASE:value - BASE + 390] = record(old)
        rc = 0
    else:
        rc = -14
    if linux:
        got = linux(nr, value, old)
        require(got == rc, f"Linux {nr} {value} got {got} wanted {rc}")
    frame = frames.registers(TAG | nr, args)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "personality frame rejected")
    if after is not None:
        struct.pack_into("<Q", ctx, STATE, after)
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"personality {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for mode in MODES:
        verify(ns, PERSONALITY, TAG | mode)
        for offset in range(mode % 7, 4097, 4):
            verify(ns, UNAME, BASE + offset)
        for offset in range(3680, 3740):
            verify(ns, UNAME, BASE + offset)
        for command in (MASK, 1, 2, 9, 0x40000, 0x4000000, 0x80000000, QUERY):
            verify(ns, PERSONALITY, command)
    struct.pack_into("<Q", ns.ctx, STATE, 1)
    verify(ns, UNAME, BASE)
    verify(ns, PERSONALITY, 0)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    original = linux.syscall(PERSONALITY, C.c_ulong(0))
    require(original >= 0, "Linux personality unavailable")

    def identity():
        data = C.create_string_buffer(390)
        require(linux.syscall(UNAME, C.byref(data)) == 0, "Linux uname unavailable")
        return [data.raw[i:i + 65].split(bytes(1), 1)[0] for i in range(0, 390, 65)]

    baseline = identity()
    version = re.fullmatch(rb"[0-9]+\.([0-9]+)\.[0-9]+(.*)", baseline[2])
    require(version and baseline[4] == b"x86_64", "expected x86-64 Linux release")
    earlier = b"2.6.%d%s" % (60 + int(version[1]), version[2])

    def call(nr, value, old):
        if nr == UNAME and value == BASE:
            fields = identity()
            expected = baseline.copy()
            if old & LINUX32:
                expected[4] = b"i686"
            if old & UNAME26:
                expected[2] = earlier
            require(fields == expected, f"Linux uname projection for {old}")
            return 0
        result = linux.syscall(nr, C.c_ulong(value))
        return -C.get_errno() if result == -1 else result

    try:
        for left, right in itertools.product(MODES, repeat=2):
            for value in (left, QUERY, TAG | right, MASK):
                verify(ns, PERSONALITY, value, call)
                verify(ns, UNAME, BASE, call)
                verify(ns, UNAME, MASK, call)
    finally:
        require(linux.syscall(PERSONALITY, C.c_ulong(original)) >= 0, "restore personality")
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = []
    old = 0
    for i, value in enumerate(MODES):
        at = 3 + i * 401
        calls.extend([(PERSONALITY | TAG, (TAG | value,), old),
                      (PERSONALITY, (MASK,), value), (UNAME, (BASE + at,), 0)])
        page[at:at + 390] = record(value)
        old = value
    calls.extend([(PERSONALITY, (1,), -95), (PERSONALITY, (QUERY,), old),
                  (UNAME, (BASE + 3707,), -14), (PERSONALITY, (0,), old),
                  (UNAME | TAG, (BASE + 3706,), 0)])
    page[3706:] = record(0)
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
    (output / "personality-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
