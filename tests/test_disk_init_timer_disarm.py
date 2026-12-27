#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify disarmed timer_settime against a Linux SIGEV_NONE timer."""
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
import test_disk_init_posix_timer as timer
from test_disk_init_credential_guest import check
from build_disk_init_timer_disarm import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SET = 223
ZERO = 0, 0, 0, 0
DORMANT = 7, 999999999, 0, 0
DIRECT = {*timer.DIRECT, SET}
LOCAL = {*timer.LOCAL, SET}
OPTIONS, COMMANDS = timer.OPTIONS, timer.COMMANDS
abi_checks = timer.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def mapped(ptr):
    return BASE <= ptr <= BASE + 4064


def apply(ctx, page, ident, new, old):
    if not new:
        return -22
    if not mapped(new):
        return -14
    sec, ns, val, frac = struct.unpack_from("<qqqq", page, new - BASE)
    if min(sec, val) < 0 or not (0 <= ns < 10**9 and 0 <= frac < 10**9):
        return -22
    current, clock = timer.state(ctx)
    if not timer.valid(current, clock):
        return -5
    if not clock or current != ident:
        return -22
    if val or frac:
        return -95
    if old:
        if not mapped(old):
            return -14
        page[old - BASE:old - BASE + 32] = bytes(32)
    return 0


def verify(ns, ident, spec, new=BASE + 3, old=BASE + 111, *, flags=0, linux=None):
    page = bytearray(frames.PAGE)
    if mapped(new):
        struct.pack_into("<qqqq", page, new - BASE, *spec)
    expected, ctx = page.copy(), bytearray(ns.ctx)
    rc = apply(ctx, expected, ident, new, old)
    args = TAG | ident, TAG | flags, new, old
    if linux:
        libc, real = linux
        require(rc not in (-95, -5) and spec[2] <= 0 and spec[3] not in range(1, 10**9),
                "Linux disarmed timer scope")
        data = C.create_string_buffer(bytes(page), len(page))
        def pointer(addr):
            if mapped(addr):
                return C.addressof(data) + addr - BASE
            require(addr in (0, 1), "Linux pointer scope")
            return addr

        got = sem.syscall(libc, SET, TAG | real, args[1], pointer(new), pointer(old))
        require(got == rc and data.raw == expected,
                f"Linux timer_settime {args} {spec} got {got} expected {rc}")
    sem.frame_check(ns, SET, args, page, expected, ctx, rc)


def specs():
    yield ZERO
    yield DORMANT
    yield ((1 << 63) - 1, 1, 0, 0)
    for i in range(4):
        for value in (-1, -(1 << 63), *((10**9, (1 << 63) - 1) if i % 2 else ())):
            spec = list(ZERO)
            spec[i] = value
            yield tuple(spec)


def host_checks(path):
    ns = timer.fixture(path)
    timer.update(ns.ctx, 123, 2)
    for offset in range(4097):
        verify(ns, 123, DORMANT, new=BASE + offset)
        verify(ns, 123, DORMANT, old=BASE + offset)
    for marker, ident, spec, flags, old in itertools.product(
            (0, 1, 2, 3), (0, 19, timer.LOW), (*specs(), (0, 0, 1, 0), (0, 0, 0, 1)),
            (0, 1, timer.LOW), (0, 1, BASE + 3, BASE + 17)):
        timer.update(ns.ctx, 19, marker)
        verify(ns, ident, spec, old=old, flags=flags)
    for ptr in (0, 1, MASK, BASE - 1):
        verify(ns, 0, ZERO, new=ptr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = timer.fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for clock in (0, 1):
        real = timer.verify(ns, timer.CREATE, clock, linux=(libc, None))
        ident = timer.state(ns.ctx)[0]
        linux = libc, real
        for flags, spec in itertools.product((0, 1, 3, timer.LOW), specs()):
            verify(ns, ident, spec, flags=flags, linux=linux)
        for new, old in itertools.product((0, 1, BASE + 3, BASE + 4064),
                                          (0, 1, BASE + 3, BASE + 17, BASE + 4064)):
            verify(ns, ident, DORMANT, new, old, linux=linux)
        timer.verify(ns, timer.GET, ident, linux=linux)
        timer.verify(ns, timer.OVERRUN, ident, linux=linux)
        timer.verify(ns, timer.DELETE, ident, linux=linux)
        verify(ns, ident, ZERO, linux=linux)
        verify(ns, ident, ZERO, new=1, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    code.append("movl $1, 0x60000f")
    struct.pack_into("<I", page, 15, 1)
    struct.pack_into("<I", page, 111, 0)
    for offset, spec in ((203, DORMANT), (301, (0, 0, 1, 0)), (405, (0, 10**9, 0, 0)),
                         (523, (-1, 0, 0, 0))):
        for i, number in enumerate(spec):
            code.append(f"movq ${number}, {BASE + offset + i * 8:#x}")
        struct.pack_into("<qqqq", page, offset, *spec)
    spec = BASE + 203
    for offset in (203, 607, 4064):
        page[offset:offset + 32] = bytes(32)
    calls = [
        (SET, (0, 0, 1, 0), -14), (SET, (0, 0, spec, 0), -22),
        (timer.CREATE, (1, BASE + 3, BASE + 111), 0),
        (SET, (0, 0, 0, 0), -22), (SET, (0, 0, BASE + 4065, 0), -14),
        (SET, (0, 0, BASE + 405, 0), -22), (SET, (0, 0, BASE + 523, 0), -22),
        (SET, (0, 0, BASE + 301, 0), -95), (SET, (0, 0, spec, BASE + 4065), -14),
        (SET | TAG, (TAG, TAG | 1, spec, BASE + 4064), 0),
        (SET, (0, 3, spec, 0), 0), (SET, (0, 0, spec, spec), 0),
        (timer.GET, (0, BASE + 607), 0), (timer.OVERRUN, (0,), 0),
        (timer.DELETE, (0,), 0), (SET, (0, 0, spec, 0), -22),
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
    (output / "timer_disarm-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

