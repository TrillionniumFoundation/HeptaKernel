#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise file synchronization and advice on resident regular files."""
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
import test_disk_init_ofd_locks as ofd
from test_disk_init_credential_guest import check
from build_disk_init_ram_advice import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
FSYNC, DATASYNC, READ, HINT, RANGE, SYNCFS = 74, 75, 187, 221, 277, 306
CALLS = FSYNC, DATASYNC, READ, HINT, RANGE, SYNCFS
MAX = (1 << 63) - 1
LIVE = (0, 1, 5, 7)
abi_checks = ofd.abi_checks


def cases():
    offsets = 0, 1, 4095, 4096, MAX - 1, MAX, MAX + 1, MASK
    lengths = 0, 1, 4096, MAX - 1, MAX, MAX + 1, MASK
    for offset, length in itertools.product(offsets, lengths):
        yield READ, offset, length, MASK
        for advice in (0, 1, 2, 3, 4, 5, 6, 0xffffffff):
            yield HINT, offset, length, advice
        for flags in (*range(9), 0xffffffff):
            yield RANGE, offset, length, flags
    for nr in (FSYNC, DATASYNC, SYNCFS):
        yield nr, 0, 0, 0
        yield nr, MASK, MASK, MASK


def expected(fd, mode, nr, offset, count, flags):
    if fd not in LIVE or (nr == READ and not mode & 1):
        return -9
    if nr == RANGE:
        return 0 if flags <= 7 and offset + count <= MAX else -22
    if nr in (READ, HINT):
        return -22 if count > MAX or (nr == HINT and flags > 5) else 0
    return 0


def verify(ns, fd, nr, offset, count, flags, rc):
    frame = frames.registers(TAG | nr, (TAG | fd, offset, count))
    frame[5] = TAG | flags
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), frames.PAGE, bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + item + frames.CANARY, len(item) + 128)
               for item in roots]
    argv = [part for buf, item in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(item))]
    require(ns.fn(*argv) == 0, "resident file frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), frames.PAGE, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} fd {fd} {offset} {count} {flags} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for mode in (1, 2, 3):
        ofd.fixture(ns, imode=mode, omode=mode)
        for i, case in enumerate(cases()):
            fd = LIVE[i % 4]
            verify(ns, fd, *case, expected(fd, mode, *case))
    for fd, nr in itertools.product((2, 3, 4, 6, 8, 0xffffffff), CALLS):
        verify(ns, fd, nr, MASK, MASK, MASK, -9)
    for at in (create.GRAPH + 8, create.GRAPH + 384 + 48 + 8,
               create.GRAPH + 776, create.GRAPH + 4888):
        ofd.fixture(ns)
        struct.pack_into("<Q", ns.ctx, at, MASK)
        for nr in CALLS:
            verify(ns, 0, nr, 0, 0, 0, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    file = os.memfd_create("ram-advice", 0)
    payload = bytes(range(32))
    try:
        require(os.write(file, payload) == len(payload), "memfd fixture")
        for mode in (1, 2, 3):
            ofd.fixture(ns, imode=mode, omode=mode)
            name = f"/proc/self/fd/{file}"
            first, second = os.open(name, mode - 1), os.open(name, mode - 1)
            table = {0: first, 1: second, 5: os.dup(second), 7: os.dup(first)}
            try:
                os.lseek(first, 1, os.SEEK_SET)
                os.lseek(second, 3, os.SEEK_SET)
                series = list(cases())
                for i, (nr, offset, count, flags) in enumerate(series + [
                        (nr, MASK, MASK, MASK) for nr in CALLS]):
                    fd = LIVE[i % 4] if i < len(series) else 8
                    value = linux.syscall(nr, C.c_ulong(TAG | table.get(fd, 0xffffffff)),
                                          C.c_ulong(offset), C.c_ulong(count), C.c_ulong(TAG | flags))
                    rc = -C.get_errno() if value == -1 else value
                    require(rc == expected(fd, mode, nr, offset, count, flags),
                            f"Linux {nr} {mode} {fd} {offset} {count} {flags} returned {rc}")
                    verify(ns, fd, nr, offset, count, flags, rc)
                require(os.lseek(table[7], 0, os.SEEK_CUR) == 1
                        and os.lseek(table[5], 0, os.SEEK_CUR) == 3
                        and os.pread(file, 4096, 0) == payload, "file data or cursor changed")
            finally:
                for fd in table.values():
                    os.close(fd)
    finally:
        os.close(file)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"."),
                      (32, b""), (40, b"abc")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, name, data = BASE, BASE + 8, BASE + 16, BASE + 40
    calls = [
        (2, (a, 2, 0), 0),
        (32, (0,), 1),
        (1, (0, data, 3), 3),
        (FSYNC | TAG, (1 | TAG,), 0),
        (DATASYNC, (0,), 0),
        (SYNCFS, (1,), 0),
        (READ, (0, 0, 4096), 0),
        (READ, (1, MASK, 1), 0),
        (READ, (0, 0, MASK), -22),
        (HINT | TAG, (1, MASK, 0, TAG | 2), 0),
        (HINT, (0, 0, 0, 4), 0),
        (HINT, (0, 0, 0, 5), 0),
        (HINT, (1, 0, 0, 6), -22),
        (RANGE, (1, 0, 0, 7), 0),
        (RANGE | TAG, (TAG, MAX - 1, 1, TAG | 2), 0),
        (RANGE, (0, MAX, 1, 0), -22),
        (RANGE, (1, MASK, 1, 7), -22),
        (RANGE, (1, 0, 0, 8), -22),
        (8, (1, 0, 1), 3),
        (17, (1, BASE + 131, 3, 0), 3),
        (2, (a, 1, 0), 2),
        (READ, (2, 0, MASK), -9),
        (HINT, (2, 0, 0, 3), 0),
        (FSYNC, (2,), 0),
        (3, (2,), 0),
        (SYNCFS, (2,), -9),
        (RANGE, (2, MASK, MASK, MASK), -9),
        (87, (b,), 0),
        (319, (name, 2), 2),
        (1, (2, data, 3), 3),
        (RANGE, (2, 1, 2, 7), 0),
        (DATASYNC, (2,), 0),
        (READ, (2, 1, 1), 0),
        (HINT, (2, 0, 4096, 4), 0),
        (SYNCFS, (2,), 0),
        (17, (2, BASE + 151, 3, 0), 3),
        (436, (0, MASK, 0), 0),
        (DATASYNC, (0,), -9),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[131:134] = page[151:154] = b"abc"
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
    result["host"] = host_checks(library)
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
    (output / "ram-advice-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
