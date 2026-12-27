#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cross-check immediate nanosleep and clock_nanosleep operations."""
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
import test_disk_init_msg_queue as queue
import test_disk_init_timer_disarm as parent
from test_disk_init_credential_guest import check
from build_disk_init_zero_sleep import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SLEEP, CLOCK = 35, 230
SUPPORTED = (0, 1, 7, 11)
DIRECT = {*parent.DIRECT, SLEEP, CLOCK}
LOCAL = {*parent.LOCAL, SLEEP, CLOCK}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def mapped(ptr):
    return BASE <= ptr <= BASE + 4080


def apply(nr, clock, req, sec, nsec):
    if nr == CLOCK and clock not in SUPPORTED:
        return -22 if clock == 10 or 12 <= clock < 1 << 31 else -95
    if not mapped(req):
        return -14
    if sec < 0 or not 0 <= nsec < 10**9:
        return -22
    return -95 if sec or nsec else 0


def verify(ns, nr, clock=0, spec=(0, 0), req=BASE + 3, rem=BASE + 101, flags=0, linux=None):
    page = bytearray(frames.PAGE)
    if mapped(req):
        struct.pack_into("<qq", page, req - BASE, *spec)
    rc = apply(nr, clock, req, *spec)
    selector = TAG | clock, TAG | flags
    args = (req, rem, MASK, MASK) if nr == SLEEP else (*selector, req, rem)
    if linux:
        require(spec == (0, 0) or spec[0] < 0 or spec[1] not in range(10**9),
                "Linux sleep scope")
        data = C.create_string_buffer(bytes(page), len(page))

        def pointer(ptr):
            if mapped(ptr):
                return C.addressof(data) + ptr - BASE
            require(ptr in (0, 1), "Linux pointer scope")
            return ptr

        prefix = () if nr == SLEEP else selector
        got = sem.syscall(linux, nr, *prefix, pointer(req), pointer(rem))
        require(got == rc and data.raw == page,
                f"Linux sleep {nr} {args} {spec} got {got} expected {rc}")
    sem.frame_check(ns, nr, args, page, page, bytearray(ns.ctx), rc)


def host_checks(path):
    ns = sem.fixture(path)
    for nr, offset in itertools.product((SLEEP, CLOCK), range(4097)):
        verify(ns, nr, req=BASE + offset)
    for clock, sec, ns_part, ptr, flags in itertools.product(
            (*range(14), 0xffffffff), (-1, 0, 1, (1 << 63) - 1),
            (-1, 0, 1, 999999999, 10**9), (0, BASE - 1, BASE + 13, TAG | BASE),
            (0, 1, 0xffffffff)):
        verify(ns, CLOCK, clock, (sec, ns_part), ptr, MASK, flags)
    for ptr in (0, 1, MASK, BASE - 1, TAG | BASE):
        verify(ns, SLEEP, req=ptr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = sem.fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    cases = ((0, 0), (-1, 0), (0, -1), (0, 10**9), (-(1 << 63), 0))
    for spec, req, rem in itertools.product(cases, (0, 1, BASE + 3, BASE + 4080),
                                           (0, 1, BASE + 3, BASE + 101)):
        verify(ns, SLEEP, spec=spec, req=req, rem=rem, linux=libc)
    for clock, flags, spec, req in itertools.product(
            (*SUPPORTED, 3, 4, 5, 6, 10, 12), (0, 1, 3), cases, (0, BASE, BASE + 4080)):
        verify(ns, CLOCK, clock, spec, req, BASE, flags, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    for offset, spec in ((3, (0, 0)), (111, (-1, 0)), (203, (0, 10**9)),
                         (301, (0, 1)), (4080, (0, 0))):
        for i, number in enumerate(spec):
            code.append(f"movq ${number}, {BASE + offset + i * 8:#x}")
        struct.pack_into("<qq", page, offset, *spec)
    req = BASE + 3
    calls = [
        (SLEEP, (0, 0), -14), (SLEEP, (TAG | req, 0), -14),
        (SLEEP, (BASE + 4081, 0), -14), (SLEEP, (BASE + 111, 0), -22),
        (SLEEP, (BASE + 203, 0), -22), (SLEEP, (BASE + 301, 0), -95),
        (SLEEP | TAG, (req, req), 0), (SLEEP, (BASE + 4080, MASK), 0),
        (CLOCK, (10, 1, 0, 0), -22), (CLOCK, (4, 0, 0, 0), -95),
        (CLOCK, (1, 0, 0, 0), -14), (CLOCK, (7, 0, BASE + 301, 0), -95),
        (CLOCK, (11, 1, BASE + 111, 0), -22),
        (CLOCK | TAG, (TAG, TAG | 1, req, MASK), 0),
        (CLOCK, (1, 0, req, req), 0), (CLOCK, (7, 3, req, 0), 0),
        (CLOCK, (11, 0, BASE + 4080, BASE + 101), 0),
    ]
    return queue.program(code, page, calls)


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
    (output / "zero_sleep-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

