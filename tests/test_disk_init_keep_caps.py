#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare PR_SET_KEEPCAPS and securebits reads on a single task."""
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
import test_disk_init_queued_signals as parent
from test_disk_init_credential_guest import check
from build_disk_init_keep_caps import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
PRCTL, GET, SET, BITS = 157, 7, 8, 27
STATE, KEEP, LOCK, LOW = 119468, 16, 32, 0xffffffff
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, {GET, SET, BITS}
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=METADATA, controls=CONTROLS):
    report = tasks.process.route.selector_checks(library, extra=DIRECT | extra, prctl=OPTIONS | controls)
    for name, direct, options in (("process", DIRECT, OPTIONS), ("accounting", LOCAL, COMMANDS)):
        selector = getattr(C.CDLL(str(library)), name + "_route")
        selector.argtypes = [C.c_uint64, C.c_uint64]
        selector.restype = C.c_uint8
        for nr, cmd in itertools.product((*range(512), LOW), (*range(128), LOW)):
            expected = nr in direct or (nr == 157 and cmd in options)
            require(selector(nr, cmd) == int(expected), f"{name} route {nr} {cmd}")
        report[name + "_cases"] = 513 * 129
    return report


def apply(ctx, option, value):
    bits = ctx[STATE]
    if bits & ~(KEEP | LOCK):
        return -5
    if option == GET:
        return int(bool(bits & KEEP))
    if option == BITS:
        return bits
    if value > 1:
        return -22
    if bits & LOCK:
        return -1
    ctx[STATE] = value * KEEP
    return 0


def verify(ns, option, value, pad=0, *, linux=None):
    page = bytearray(frames.PAGE)
    ctx = bytearray(ns.ctx)
    rc = apply(ctx, option, value)
    args = TAG | option, value, pad, pad, pad
    if linux:
        got = sem.syscall(linux, PRCTL, *args)
        require(got == rc, f"Linux keep caps {args} got {got} expected {rc}")
    sem.frame_check(ns, PRCTL, args, page, page, ctx, rc)


def fixture(path):
    ns = sem.fixture(path)
    ns.ctx[STATE - 4:STATE + 4] = b"SEMA" + bytes(1) + b"ABC"
    return ns


def host_checks(path):
    ns = fixture(path)
    for raw, op, value in itertools.product(range(256), (GET, SET, BITS),
                                             (0, 1, 2, LOW, 1 << 32, MASK)):
        ns.ctx[STATE] = raw
        verify(ns, op, value, MASK)
    for initial in (0, KEEP, LOCK, KEEP | LOCK):
        ns.ctx[STATE] = initial
        for value in (0, 1, 0, 1, 2, 1 << 32, 0):
            for op in (SET, GET, BITS):
                verify(ns, op, value)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    initial = sem.syscall(libc, PRCTL, BITS, 0, 0, 0, 0)
    require(initial in (0, KEEP), "Linux child has additional securebits")
    ns.ctx[STATE] = initial
    for pad, value in itertools.product((0, MASK), (0, 1, 2, LOW, 1 << 32, MASK, 0)):
        for op in (SET, GET, BITS):
            verify(ns, op, value, pad, linux=libc)
    verify(ns, SET, int(bool(initial)), linux=libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    key = 0x80001234
    calls = [
        (PRCTL, (GET, 0), 0), (PRCTL, (BITS, 0), 0),
        (sem.GET, (key, 1, 0o1600), 0),
        (PRCTL | TAG, (TAG | SET, 1, MASK, MASK, MASK), 0),
        (PRCTL, (GET, MASK), 1), (PRCTL, (BITS, 1), KEEP),
        (sem.GET, (key, 0, 0), 0), (sem.CTL, (0, 0, sem.REMOVE, 0), 0),
        (PRCTL, (SET, 2), -22), (PRCTL, (SET, 1 << 32), -22),
        (PRCTL, (GET, 0), 1), (PRCTL, (BITS, 0), KEEP),
        (PRCTL, (SET, 1), 0), (PRCTL, (SET, 0), 0),
        (PRCTL, (GET, 1), 0), (PRCTL, (BITS, 0), 0),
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
    (output / "keep_caps-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

