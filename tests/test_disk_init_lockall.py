#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check whole-task lock refusals and unlock effects against Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import mmap
import resource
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
import test_disk_init_page_locks as locks
import test_disk_init_memlock_limit as limits
from test_disk_init_credential_guest import check
from build_disk_init_lockall import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
LOCK, RELEASE = 151, 152
DIRECT = {*limits.DIRECT, LOCK, RELEASE}
OPTIONS = limits.OPTIONS
abi_checks = limits.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def acquire(flags, soft):
    mode = flags & 0xffffffff
    if mode > 7 or not mode & 3:
        return -22
    if not soft:
        return -1
    if mode & 1:
        return -12
    return -95


def vectors(soft):
    for flags in (*range(16), TAG | 1, TAG | 5, MASK):
        if flags in (2, 6) and soft:
            continue
        yield LOCK, (flags, MASK, MASK), acquire(flags, soft), None
    for nr, arg in ((locks.MLOCK, 0), (locks.MLOCK2, 1)):
        rc = 0 if soft == 4096 else -12 if soft else -1
        yield nr, (BASE, 4096, arg), rc, None if rc else arg + 1
        yield LOCK, (5, MASK, MASK), acquire(5, soft), None
        yield locks.pages.MSYNC, (BASE, 1, 2), 0 if rc else -16, None
        yield RELEASE, (MASK, MASK, MASK), 0, 0
        yield locks.pages.MSYNC, (BASE, 1, 2), 0, None
        yield RELEASE, (0, 0, 0), 0, 0


def host_checks(library):
    ns = create.sx.namespace(library)
    for soft in (0, 1, 4095, 4096):
        limits.prepare(ns, soft)
        for vector in vectors(soft):
            locks.verify(ns, *vector)
        for flags in range(1024):
            locks.verify(ns, LOCK, (TAG | flags, 0, 0), acquire(flags, soft))
    limits.prepare(ns, 4096, 1)
    locks.verify(ns, LOCK, (1, 0, 0), -5)
    struct.pack_into("<Q", ns.ctx, locks.STATE, 3)
    locks.verify(ns, RELEASE, (0, 0, 0), -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        address = C.addressof(C.c_char.from_buffer(page))
        for soft in (4096, 4095, 1, 0):
            resource.setrlimit(resource.RLIMIT_MEMLOCK, (soft, 4096))
            limits.prepare(ns, soft)
            for nr, args, rc, after in vectors(soft):
                page[:] = frames.PAGE
                first = address if nr not in (LOCK, RELEASE) else args[0]
                raw = map(C.c_ulong, (first, *args[1:]))
                result = linux.syscall(nr, *raw)
                got = -C.get_errno() if result == -1 else result
                require((got, page[:]) == (rc, frames.PAGE), f"Linux {nr} {args} got {got}, wanted {rc}")
                locks.verify(ns, nr, args, rc, after)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb", "movq $0, 0x600011", "movq $4096, 0x600019"]
    page = bytearray(frames.PAGE)
    struct.pack_into("<2Q", page, 17, 0, 4096)
    calls = [
        (LOCK, (0,), -22), (LOCK | TAG, (4,), -22), (LOCK, (TAG | 1,), -12),
        (LOCK, (3,), -12), (LOCK, (7,), -12), (LOCK, (2,), -95),
        (locks.MLOCK2, (BASE, 1, 1), 0), (LOCK, (5,), -12),
        (locks.pages.MSYNC, (BASE, 4096, 6), -16), (RELEASE, (MASK,), 0),
        (locks.pages.MSYNC, (BASE, 1, 2), 0), (RELEASE | TAG, (), 0),
        (locks.MLOCK, (BASE, 4096), 0), (limits.SET, (8, BASE + 17), 0),
        (LOCK, (1,), -1), (LOCK, (6,), -1), (LOCK, (8,), -22),
        (locks.pages.MSYNC, (BASE, 1, 2), -16), (RELEASE, (), 0),
        (locks.pages.MSYNC, (BASE, 1, 2), 0),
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
    (output / "lockall-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
