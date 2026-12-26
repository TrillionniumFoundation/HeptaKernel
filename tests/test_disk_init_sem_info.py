#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check per-namespace semaphore capacities and usage."""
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
import test_disk_init_sem_metadata as parent
from test_disk_init_credential_guest import check
from build_disk_init_sem_info import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
CONFIG, USAGE, SIZE = 3, 19, 40
COMMAND_SET = (*parent.COMMAND_SET, CONFIG, USAGE)
DIRECT, LOCAL, OPTIONS, COMMANDS = parent.DIRECT, parent.LOCAL, parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def record(cmd, active):
    legacy = 32000 * 32000
    size, max_adjust = (int(active), int(active)) if cmd == USAGE else (20, 32767)
    return struct.pack("<10I", legacy, 1, 1, legacy, 1, 500, 500, size, 32767, max_adjust)


def apply(ctx, page, first, cmd, arg):
    if cmd in parent.COMMAND_SET:
        return parent.apply(ctx, page, first, cmd, arg)
    ident, mode, value, pid = sem.state(ctx)
    if not sem.valid(ident, mode, value, pid):
        return -5
    if first >= 1 << 31:
        return -22
    if not BASE <= arg <= BASE + 4096 - SIZE:
        return -14
    at = arg - BASE
    page[at:at + SIZE] = record(cmd, bool(mode))
    return ident & 32767 if mode else 0


def verify(ns, first, cmd, arg=BASE + 3, *, linux=None):
    page = bytearray(frames.PAGE)
    ctx, expected = bytearray(ns.ctx), page.copy()
    rc = apply(ctx, expected, first, cmd, arg)
    args = TAG | first, MASK, TAG | cmd, arg
    if linux:
        libc, real = linux
        at = arg - BASE
        require(0 <= at <= 4096 - SIZE or not arg, "Linux request")
        data = C.create_string_buffer(bytes(page), len(page))
        ptr = C.addressof(data) + at if arg else 0
        got = sem.syscall(libc, sem.CTL, *args[:3], ptr)
        if rc < 0:
            require(got == rc and page == data.raw, f"Linux info {got} expected {rc}")
        else:
            require(got >= 0, "Linux info failure")
            if real is not None:
                require(got >= (real & 32767), "Linux last index excludes private set")
            want = list(struct.unpack_from("<10I", expected, at))
            values = struct.unpack_from("<10I", data.raw, at)
            for field in (1, 2, 4, 5):
                require(values[field] > 0, "nonpositive Linux capacity")
                want[field] = values[field]
            if cmd == USAGE:
                minimum = int(real is not None)
                require(minimum <= values[7] <= values[9], "Linux set and semaphore counts")
                require(values[7] <= values[1] and values[9] <= values[2], "Linux capacity")
                want[7], want[9] = values[7], values[9]
            host = expected.copy()
            struct.pack_into("<10I", host, at, *want)
            require(data.raw == host, "Linux info fields or extent")
    sem.frame_check(ns, sem.CTL, args, page, expected, ctx, rc)


def host_checks(path):
    ns = sem.fixture(path)
    for first, cmd, offset in itertools.product(
            (0, 7, 0x7fffffff, 0x80000000, sem.LOW), (CONFIG, USAGE), range(0, 4097, 4)):
        verify(ns, first, cmd, BASE + offset)
    for ident, mode, cmd in itertools.product(
            (1, 32767, 32768, 65543, 0x7fffffff), (0, 1, 512, 1023, 1024), (CONFIG, USAGE)):
        sem.update(ns.ctx, ident, mode, 0, 0)
        for arg in (0, BASE - 1, BASE, BASE + 3, BASE + 4056, BASE + 4057, MASK):
            verify(ns, 76, cmd, arg)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = sem.fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for trial in range(3):
        for cmd in (CONFIG, USAGE):
            verify(ns, trial, cmd, linux=(libc, None))
        with sem.private_set(ns) as (_, linux):
            for first, cmd, arg in itertools.product(
                    (0, 17, 0x7fffffff, 0x80000000, sem.LOW), (CONFIG, USAGE),
                    (0, BASE, BASE + 3, BASE + 4056)):
                verify(ns, first, cmd, arg, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for offset, cmd, active in ((3, CONFIG, False), (71, USAGE, False), (131, USAGE, True),
                                (195, USAGE, False), (293, CONFIG, True), (4056, USAGE, True)):
        page[offset:offset + SIZE] = record(cmd, active)
    calls = [
        (sem.CTL, (0, 1, CONFIG, BASE + 3), 0), (sem.CTL, (0, 0, USAGE, BASE + 71), 0),
        (sem.GET, (0, 1, 0), 0), (sem.CTL | TAG, (TAG | 71, MASK, TAG | USAGE, BASE + 131), 0),
        (sem.CTL, (0, 0, sem.REMOVE, 0), 0), (sem.CTL, (77, 7, USAGE, BASE + 195), 0),
        (sem.GET, (0, 1, 0o600), 1), (sem.CTL, (0, 0, CONFIG, BASE + 293), 1),
        (sem.CTL, (0, 0, USAGE, BASE + 4056), 1), (sem.CTL, (0, 0, USAGE, BASE + 4057), -14),
        (sem.CTL, (MASK, MASK, USAGE, 0), -22), (sem.CTL, (0, 0, CONFIG, 0), -14),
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
    (output / "sem_info-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

