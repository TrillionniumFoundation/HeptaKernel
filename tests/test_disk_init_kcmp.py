#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare live descriptions and task resources against Linux kcmp."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
import tempfile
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
import test_disk_init_migrate_pages as migration
import test_disk_init_fd_queries as files
import test_disk_init_futex_words as words
from test_disk_init_credential_guest import check
from build_disk_init_kcmp import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
KCMP, EPOLL = 312, 7
DIRECT = {*migration.DIRECT, KCMP}
OPTIONS = migration.OPTIONS
abi_checks = migration.abi_checks
LOW = 0xffffffff


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def verify(ns, args, shared=False, efd=1, linux=None):
    pid1, pid2, kind, first, other = args
    page = bytearray(frames.PAGE)
    kind &= LOW
    left, right = first & LOW, other & LOW
    if kind == EPOLL and BASE <= other <= BASE + 4084:
        struct.pack_into("<III", page, other - BASE, efd, 1, 0)
        right = efd
    if pid1 & LOW != 1 or pid2 & LOW != 1:
        rc = -3
    elif kind not in (0, EPOLL):
        rc = 0 if kind < EPOLL else -22
    elif kind == EPOLL and not BASE <= other <= BASE + 4084:
        rc = -14
    elif left not in files.LIVE or right not in files.LIVE:
        rc = -9
    elif kind == EPOLL:
        rc = -22
    else:
        first_group, second_group = left in (0, 7), right in (0, 7)
        rc = 0 if shared or first_group == second_group else 1 if first_group else 2
    if linux:
        native = linux(args, efd)
        require(native == rc if rc <= 0 else native in (1, 2),
                f"Linux kcmp {args} got {native}, expected {rc} up to ordering")
    words.verify(ns, KCMP, args, rc, page, page)


def vectors():
    for left, right in itertools.product(files.SLOTS, repeat=2):
        yield (1, 1, 0, left, right), 0
        yield (1 | TAG, 1, TAG, TAG | left, TAG | right), 0
        yield (1, 1, 7, left, BASE + 17), right
    for kind, pid1, pid2 in itertools.product((*range(1, 9), MASK), (0, 1, MASK), (1, MASK)):
        yield (pid1, pid2, kind, MASK, MASK), 0


def host_checks(library):
    ns = create.sx.namespace(library)
    for same, shared in ((False, False), (True, False), (True, True)):
        files.fixture(ns, same, shared, 0, 0)
        for args, efd in vectors():
            verify(ns, args, shared, efd)
    for offset in range(4097):
        verify(ns, (1, 1, EPOLL, 0, BASE + offset))
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    pid = os.getpid()
    with tempfile.TemporaryDirectory() as root:
        for same, shared in ((False, False), (True, False), (True, True)):
            files.fixture(ns, same, shared, 0, 0)
            first = os.open(Path(root) / "first", os.O_CREAT | os.O_RDWR, 0o600)
            second = os.dup(first) if shared else os.open(
                Path(root) / ("first" if same else "other"), os.O_CREAT | os.O_RDWR, 0o600)
            table = {0: first, 7: os.dup(first), 1: second, 5: os.dup(second)}
            order = {}

            def fd(value):
                return (value & ~LOW) | table.get(value & LOW, LOW)

            def call(args, efd):
                p1, p2, kind, a, b = args
                raw = [(p & ~LOW) | pid if p & LOW == 1 else p for p in (p1, p2)]
                slot = C.create_string_buffer(struct.pack("<III", fd(efd), 1, 0))
                if kind & LOW == EPOLL:
                    other = C.addressof(slot) if b == BASE + 17 else b
                else:
                    other = fd(b)
                result = linux.syscall(KCMP, *(C.c_ulong(v) for v in (*raw, kind, fd(a), other)))
                if result in (1, 2):
                    key = (a & LOW in (0, 7), b & LOW in (0, 7))
                    require(order.setdefault(key, result) == result, "unstable comparison")
                    require(order.setdefault(key[::-1], 3 - result) == 3 - result,
                            "comparison is not antisymmetric")
                return -C.get_errno() if result == -1 else result

            try:
                for args, efd in vectors():
                    verify(ns, args, shared, efd, call)
            finally:
                for descriptor in table.values():
                    os.close(descriptor)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    page[:8] = b"alpha" + bytes(3)
    struct.pack_into("<III", page, 21, 1, 2, 0)
    for offset in (0, 21, 25):
        word, = struct.unpack_from("<Q", page, offset)
        code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + offset:#x}"])
    calls = [
        (KCMP, (1, 1, 0, 0, 0), -9), (2, (BASE, 2, 0), 0),
        (2, (BASE, 2, 0), 1), (32, (0,), 2),
        (KCMP, (1, 1, 0, 0, 2), 0), (KCMP, (1, 1, 0, 0, 1), 1),
        (KCMP | TAG, (1 | TAG, 1, TAG, 1, 2 | TAG), 2),
        (KCMP, (1, 1, 7, 2, BASE + 21), -22), (KCMP, (1, 1, 7, 5, MASK), -14),
        (33, (1, 2), 2), (KCMP, (1, 1, 0, 1, 2), 0),
        (3, (1,), 0), (KCMP, (1, 1, 0, 1, 2), -9), (KCMP, (1, 1, 0, 0, 2), 1),
        (KCMP, (1, 1, 7, 0, BASE + 21), -9), (KCMP, (0, 1, 1, 0, 0), -3),
        (KCMP, (1, 1, 8, 0, 0), -22), (KCMP, (1, 2, 8, 0, 0), -3),
    ]
    calls.extend((KCMP, (1, 1, kind, MASK, MASK), 0) for kind in range(1, 7))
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
    (output / "kcmp-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
