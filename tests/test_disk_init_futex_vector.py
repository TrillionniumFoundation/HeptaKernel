#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare futex vector admission, wait setup and requeue results with Linux."""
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
import test_disk_init_memfd_write as writes
import test_disk_init_futex_words as words
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_futex_vector import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
FUTEX, WAITV, MOVE = words.FUTEX, 449, 456
WORD, OTHER, TIME, VECTOR = words.WORD, words.OTHER, words.TIME, BASE + 251
LOW = words.LOW
DIRECT = {*words.DIRECT, WAITV, MOVE}
OPTIONS = words.OPTIONS
abi_checks = writes.abi_checks


def memory(entries, *, pos=VECTOR, address=BASE):
    page = words.memory(other=22)
    for i, (expected, ptr, flags, reserved) in enumerate(entries):
        at = pos - BASE + 24 * i
        if BASE <= ptr < BASE + 4096:
            ptr = address + ptr - BASE
        struct.pack_into("<QQII", page, at, expected, ptr, flags, reserved)
    return page


def vector_cases():
    for first, second, value, prior in itertools.product((2, 130), (2, 130), (20, 21), (21, 22)):
        entries = ((value, WORD, first, 0), (prior, OTHER, second, 0))
        rc = -110 if value == 21 and prior == 22 else -11
        for clock in (0, 1):
            yield WAITV, (VECTOR, 2, 0, TIME, clock), entries, rc
        for wake, move in ((0, 0), (1, 0), (0, 1), (1, 1), (3, 7), (LOW, 0), (0, LOW)):
            result = (-22 if first != second or max(wake, move) > 0x7fffffff
                      else 0 if value == 21 else -11)
            yield MOVE, (VECTOR, 0, wake, move), entries, result
    for value, addr, flags, reserved in itertools.product(
            (21, 20), (WORD, WORD + 1, 0), (2, 130, 0, 1, 3, 256), (0, 1)):
        entries = ((value, WORD, 130, 0), (21, addr, flags, reserved))
        if flags not in (2, 130) or reserved or addr == WORD + 1:
            rc = -22
        elif not addr and flags == 2:
            rc = -14
        else:
            rc = -11 if value != 21 else -110 if addr else -14
        yield WAITV, (VECTOR, 2, 0, TIME, 1), entries, rc
        rc = -22 if flags != 130 or reserved or addr == WORD + 1 else 0 if value == 21 else -11
        yield MOVE, (VECTOR, 0, 1, 1), entries, rc
    entries = ((21, WORD, 2, 0), (1 << 32, OTHER, 2, 0))
    yield WAITV, (VECTOR, 2, 0, TIME, 1), entries, -22
    yield MOVE, (VECTOR, 0, 0, 0), entries, -22
    for count in (1, 2, 3, 7, 16, 64, 127, 128):
        entries = ((21, WORD, 130, 0),) * count
        yield WAITV, (VECTOR, count, 0, TIME, 1), entries, -110
        entries = (*entries[:-1], (22, WORD, 2, 0))
        yield WAITV, (VECTOR, count, 0, TIME, 1), entries, -11
    for count in (0, 129, LOW):
        yield WAITV, (VECTOR, count, 0, TIME, 1), (), -22
    for ptr in (0, 1):
        rc = -14 if ptr else -22
        yield WAITV, (ptr, 1, 0, TIME, 1), (), rc
        yield MOVE, (ptr, 0, 1, 1), (), rc
    yield WAITV, (VECTOR, 2, 1, TIME, 1), (), -22
    yield WAITV, (VECTOR, 2, 0, TIME, 2), (), -22
    yield WAITV, (VECTOR, 2, 0, 1, 1), (), -14
    yield MOVE, (VECTOR, 1, 0, 1), (), -22


def legacy_cases():
    for private, cmd, addr, dest, counts, value in itertools.product(
            (0, 128), (3, 4), (WORD, 0, WORD + 1), (OTHER, 0, OTHER + 1),
            ((0, 0), (1, 1), (LOW, 0), (0, LOW)), (20, 21)):
        wake, move = counts
        if max(counts) > 0x7fffffff:
            rc = -22
        elif addr == WORD + 1:
            rc = -22
        elif not addr and not private:
            rc = -14
        elif dest == OTHER + 1:
            rc = -22
        elif not dest and not private:
            rc = -14
        elif cmd == 4 and not addr:
            rc = -14
        else:
            rc = -11 if cmd == 4 and value != 21 else 0
        yield FUTEX, (addr, private | cmd, wake, move, dest, value), (), rc


def host_checks(library):
    ns = create.sx.namespace(library)
    for nr, args, entries, rc in itertools.chain(vector_cases(), legacy_cases()):
        page = memory(entries)
        words.verify(ns, nr, args, rc, page, page)
    for count in range(1, 129):
        entries = ((21, WORD, 130, 0),) * count
        pos = BASE + 4096 - count * 24
        page = memory(entries, pos=pos)
        words.verify(ns, WAITV, (pos, TAG | count, TAG, TIME, TAG | 1), -110, page, page)
        words.verify(ns, WAITV, (pos, count, 0, 0, LOW), -95, page, page)
        if count < 128:
            words.verify(ns, WAITV, (pos, count + 1, 0, TIME, 1), -14, page, page)
        for slot in {0, count // 2, count - 1}:
            offset = pos - BASE + slot * 24
            page[offset] = 20
            words.verify(ns, WAITV, (pos, count, 0, TIME, 0), -11, page, page)
            page[offset] = 21
            page[offset + 23] = 1
            words.verify(ns, WAITV, (pos, count, 0, TIME, 0), -22, page, page)
            page[offset + 23] = 0
    page = memory(())
    for pos in range(4073, 4096):
        words.verify(ns, WAITV, (BASE + pos, 1, 0, TIME, 0), -14, page, page)
        words.verify(ns, MOVE, (BASE + pos, 0, 1, 1), -14, page, page)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    for nr, args, entries, rc in itertools.chain(vector_cases(), legacy_cases()):
        data = C.create_string_buffer(4096)
        address = C.addressof(data)
        before = bytes(memory(entries, address=address))
        data.raw = before
        actual = list(args)
        for i in {FUTEX: (0, 4), WAITV: (0, 3), MOVE: (0,)}[nr]:
            if BASE <= args[i] < BASE + 4096:
                actual[i] = address + args[i] - BASE
        result = linux.syscall(nr, *(C.c_ulong(x) for x in actual))
        status = -C.get_errno() if result == -1 else result
        require(status == rc and data.raw == before, f"Linux {nr} {args} got {status} wanted {rc}")
        user = memory(entries)
        words.verify(ns, nr, args, status, user, user)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, val in ((WORD - BASE, 21), (OTHER - BASE, 22), (TIME - BASE, 0),
                     (TIME - BASE + 8, 0)):
        struct.pack_into("<Q", page, off, val)
    vectors = (
        ((21, WORD, 130, 0), (22, OTHER, 130, 0)),
        ((20, WORD, 2, 0), (22, OTHER, 2, 0)),
        ((21, WORD, 2, 0), (22, OTHER, 130, 0)),
        ((20, WORD, 2, 0), (22, OTHER + 1, 2, 0)),
        ((20, WORD, 2, 0), (22, OTHER, 2, 1)),
    )
    for index, entries in enumerate(vectors):
        for j, entry in enumerate(entries):
            struct.pack_into("<QQII", page, VECTOR - BASE + 48 * index + 24 * j, *entry)
    addresses = [WORD, OTHER, TIME, TIME + 8, *range(VECTOR, VECTOR + 240, 8)]
    for addr in addresses:
        value, = struct.unpack_from("<Q", page, addr - BASE)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {addr:#x}"])
    a, b, c, d, e = [VECTOR + i * 48 for i in range(5)]
    calls = [
        (WAITV, (a, 2, 0, TIME, 1), -110),
        (WAITV, (b, 2, 0, TIME, 0), -11),
        (WAITV, (c, 2, 0, TIME, 1), -110),
        (WAITV, (d, 2, 0, TIME, 1), -22),
        (WAITV, (e, 2, 0, TIME, 1), -22),
        (WAITV, (a, 2, 0, 0, 0), -95),
        (MOVE, (a, 0, 1, 1), 0),
        (MOVE, (b, 0, 1, 1), -11),
        (MOVE, (c, 0, 1, 1), -22),
        (MOVE, (d, 0, 1, 1), -22),
        (MOVE, (e, 0, 1, 1), -22),
        (MOVE, (a, 0, 0, MASK), -22),
        (MOVE, (a, 1, 1, 1), -22),
        (MOVE, (BASE + 4088, 0, 1, 1), -14),
        (FUTEX, (WORD, 3, 1, 1, OTHER, 20), 0),
        (FUTEX, (WORD, 4, 1, 1, OTHER, 20), -11),
        (FUTEX, (WORD, 132, 0, 1, OTHER, 21), 0),
        (FUTEX, (WORD, 132, 0, MASK, OTHER, 21), -22),
        (FUTEX, (WORD, 5, 1, 1, WORD, words.encode(1, 0, -1)), 0),
        (MOVE, (a, 0, 1, 1), -11),
        (MOVE, (b, 0, 1, 1), 0),
        (WAITV, (b, 2, 0, TIME, 1), -110),
        (WAITV, (a, 2, 0, 0, 0), -11),
        (WAITV, (a, 129, 0, TIME, 1), -22),
        (WAITV, (a, 1, 0, 1, 1), -14),
    ]
    struct.pack_into("<I", page, WORD - BASE, 20)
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
    result["selector"] = route.selector_checks(library, extra=DIRECT, prctl=OPTIONS)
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
    (output / "futex-vector-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
