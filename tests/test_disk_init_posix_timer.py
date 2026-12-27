#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise creation, queries and deletion of a disarmed POSIX timer."""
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
import test_disk_init_shm_lock as parent
from test_disk_init_credential_guest import check
from build_disk_init_posix_timer import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
CREATE, GET, OVERRUN, DELETE = 222, 224, 225, 226
STATE, LOW = 122224, 0xffffffff
DIRECT = {*parent.DIRECT, CREATE, GET, OVERRUN, DELETE}
LOCAL = {*parent.LOCAL, CREATE, GET, OVERRUN, DELETE}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def fixture(path):
    ns = sem.fixture(path)
    ns.ctx[STATE - 1:STATE + 9] = b"L" + bytes(8) + b"R"
    return ns


def update(ctx, ident, marker):
    struct.pack_into("<II", ctx, STATE, ident, marker)


def state(ctx):
    return struct.unpack_from("<II", ctx, STATE)


def valid(ident, marker):
    return (ident < 1 << 31 and marker <= 2) or (ident == 1 << 31 and not marker)


def apply(ctx, page, nr, first, arg, out):
    ident, marker = state(ctx)
    if not valid(ident, marker):
        return -5
    if nr == CREATE:
        if arg and not BASE <= arg <= BASE + 4032:
            return -14
        if 12 <= first < 1 << 31:
            return -22
        if first > 1 or not arg:
            return -95
        if marker or ident >= 1 << 31:
            return -11
        notify, = struct.unpack_from("<I", page, arg - BASE + 12)
        if notify != 1:
            return -95 if notify in (0, 2, 4) else -22
        if not BASE <= out <= BASE + 4092:
            return -14
        update(ctx, ident, first + 1)
        struct.pack_into("<I", page, out - BASE, ident)
        return 0
    if first != ident or not marker:
        return -22
    if nr == DELETE:
        update(ctx, ident + 1, 0)
    elif nr == GET:
        if not BASE <= arg <= BASE + 4064:
            return -14
        page[arg - BASE:arg - BASE + 32] = bytes(32)
    return 0


def verify(ns, nr, first, arg=BASE + 3, out=BASE + 101, *, notify=1, linux=None):
    page = bytearray(frames.PAGE)
    if nr == CREATE and BASE <= arg <= BASE + 4032:
        struct.pack_into("<I", page, arg - BASE + 12, notify)
    ctx, expected = bytearray(ns.ctx), page.copy()
    rc = apply(ctx, expected, nr, first, arg, out)
    args = TAG | first, arg, out, MASK
    if linux:
        libc, real = linux
        require(rc not in (-95, -11), "Linux timer scope")
        require(not arg or BASE <= arg <= BASE + (4032 if nr == CREATE else 4064),
                "Linux event or output span")
        data = C.create_string_buffer(bytes(page), len(page))
        at = C.addressof(data)
        ptr = at + arg - BASE if arg else 0
        if nr == CREATE:
            require(not out or BASE <= out <= BASE + 4092, "Linux ID span")
            got = sem.syscall(libc, nr, args[0], ptr, at + out - BASE if out else 0)
            if got == 0:
                real, = struct.unpack_from("<I", data.raw, out - BASE)
                require(real < 1 << 31, "Linux timer ID")
                struct.pack_into("<I", data, out - BASE, state(ctx)[0])
        else:
            got = sem.syscall(libc, nr, TAG | real, ptr)
        require(got == rc and data.raw == expected,
                f"Linux timer {nr} {args} got {got} expected {rc}")
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)
    if linux and nr == CREATE and not rc:
        return real
    return rc


def host_checks(path):
    ns = fixture(path)
    for first, notify, ptr, out in itertools.product(
            (0, 1, 2, 7, 12, LOW), (0, 1, 2, 3, 4, LOW), (0, BASE, BASE + 4032, BASE + 4033),
            (0, BASE, BASE + 15, BASE + 4092, BASE + 4093)):
        update(ns.ctx, 13, 0)
        verify(ns, CREATE, first, ptr, out, notify=notify)
    for at in range(4097):
        update(ns.ctx, 0x71234567, 0)
        verify(ns, CREATE, 1, BASE + at)
        update(ns.ctx, 0x71234567, 0)
        verify(ns, CREATE, 1, out=BASE + at)
        update(ns.ctx, 17, 1)
        verify(ns, GET, 17, BASE + at)
    for raw, nr, first in itertools.product(
            ((0, 3), (0, 2), (7, 1), (0x7fffffff, 1), (1 << 31, 0), (1 << 31, 1), (LOW, 0)),
            (CREATE, GET, OVERRUN, DELETE), (0, 1, 7, 0x7fffffff, LOW)):
        update(ns.ctx, *raw)
        verify(ns, nr, first)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for clock, out in itertools.product((0, 1), (BASE, BASE + 15, BASE + 101, BASE + 4092)):
        real = verify(ns, CREATE, clock, out=out, linux=(libc, None))
        ident = state(ns.ctx)[0]
        linux = libc, real
        for arg in (0, BASE, BASE + 3, BASE + 4064):
            verify(ns, GET, ident, arg, linux=linux)
        verify(ns, OVERRUN, ident, linux=linux)
        verify(ns, DELETE, ident, linux=linux)
        for nr in (GET, OVERRUN, DELETE):
            verify(ns, nr, ident, linux=linux)
    verify(ns, CREATE, 12, linux=(libc, None))
    verify(ns, CREATE, 0, out=0, linux=(libc, None))
    verify(ns, CREATE, 1, notify=3, linux=(libc, None))
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    code.extend(["movl $1, 0x60000f", "movl $3, 0x600073"])
    struct.pack_into("<I", page, 15, 1)
    struct.pack_into("<I", page, 115, 3)
    struct.pack_into("<I", page, 201, 0)
    struct.pack_into("<I", page, 4092, 1)
    page[301:333] = bytes(32)
    page[401:433] = bytes(32)
    event = BASE + 3
    calls = [
        (GET, (0, 0), -22), (CREATE, (0, BASE + 4033, 0), -14),
        (CREATE, (0, BASE + 103, BASE + 201), -22),
        (CREATE, (1, event, BASE + 4093), -14),
        (CREATE | TAG, (TAG | 1, event, BASE + 201), 0),
        (CREATE, (0, event, BASE + 201), -11), (GET, (0, 0), -14),
        (GET, (0, BASE + 301), 0), (OVERRUN, (0,), 0), (DELETE, (0,), 0),
        (OVERRUN, (0,), -22), (CREATE, (0, event, BASE + 4092), 0),
        (DELETE, (0,), -22), (GET, (1, BASE + 401), 0),
        (OVERRUN, (1,), 0), (DELETE, (1,), 0), (DELETE, (1,), -22),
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
    (output / "posix_timer-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

