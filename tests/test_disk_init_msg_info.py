#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare message queue capacities, live indices and payload counters."""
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
import test_disk_init_msg_send as send
import test_disk_init_msg_receive as parent
from test_disk_init_credential_guest import check
from build_disk_init_msg_info import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
CONFIG, USAGE, SIZE = 3, 12, 32
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def record(cmd, active, stored):
    pool, headers, qty = 512000, 16384, 16384
    if cmd == USAGE:
        pool, headers, qty = int(active), int(bool(stored)), max(0, stored - 1)
    return struct.pack("<7IH2x", pool, headers, 16, 16, 1, 16, qty, 65535)


def verify(ns, first, cmd, arg=BASE + 3, *, linux=None):
    page = bytearray(frames.PAGE)
    ctx, expected = bytearray(ns.ctx), page.copy()
    ident, mode, cap, stored, sent, read, key = queue.state(ctx)
    at = arg - BASE
    if not queue.valid(ctx):
        rc = -5
    elif first >= 1 << 31:
        rc = -22
    elif not 0 <= at <= 4096 - SIZE:
        rc = -14
    else:
        expected[at:at + SIZE] = record(cmd, bool(mode), stored)
        rc = (ident & 32767) if mode else 0
    args = TAG | first, TAG | cmd, arg, MASK
    if linux:
        libc, real = linux
        require(0 <= at <= 4096 - SIZE or not arg, "Linux request")
        data = C.create_string_buffer(bytes(page), len(page))
        ptr = C.addressof(data) + at if arg else 0
        got = sem.syscall(libc, queue.CTL, args[0], args[1], ptr)
        if rc < 0:
            require(got == rc and page == data.raw, f"Linux info {got} expected {rc}")
        else:
            require(got >= (real & 32767), "Linux last index excludes private queue")
            values = struct.unpack_from("<7I", data.raw, at)
            want = list(struct.unpack_from("<7I", expected, at))
            for field in (2, 3, 4):
                require(values[field] > 0, "nonpositive Linux capacity")
                want[field] = values[field]
            if cmd == USAGE:
                for field in (0, 1, 6):
                    require(values[field] >= want[field], "Linux usage excludes private queue")
                    want[field] = values[field]
                require(values[0] <= values[4], "Linux queue capacity")
            host = expected.copy()
            struct.pack_into("<7I", host, at, *want)
            require(data.raw == host, "Linux info fields or extent")
    sem.frame_check(ns, queue.CTL, args, page, expected, ctx, rc)


def host_checks(path):
    ns = queue.fixture(path)
    for cmd, offset in itertools.product((CONFIG, USAGE), range(4097)):
        verify(ns, 0, cmd, BASE + offset)
    for ident, mode, cmd, first in itertools.product(
            (0, 1, 32767, 32768, 65543, 0x7fffffff), (0, 511, 512, 1023),
            (CONFIG, USAGE), (1, 0x7fffffff, 0x80000000, queue.LOW)):
        queue.update(ns.ctx, ident, mode, 16 if mode else 0)
        for arg in (0, BASE - 1, BASE, BASE + 3, BASE + 4064, BASE + 4065, MASK):
            verify(ns, first, cmd, arg)
    for size in range(17):
        parent.fixture(ns, size)
        verify(ns, 7, USAGE)
        verify(ns, 7, CONFIG)
        parent.receive(ns, 0, 0, 16)
        verify(ns, 7, USAGE)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = queue.fixture(path)
    with queue.private_queue(ns) as (ident, linux):
        for first, cmd, arg in itertools.product(
                (0, 17, 0x7fffffff, 0x80000000, queue.LOW), (CONFIG, USAGE),
                (0, BASE, BASE + 3, BASE + 4064)):
            verify(ns, first, cmd, arg, linux=linux)
        for size in range(17):
            send.send(ns, ident, 7, size, linux=linux)
            verify(ns, ident, USAGE, linux=linux)
            verify(ns, ident, CONFIG, linux=linux)
            parent.receive(ns, ident, 0, 16, linux=linux)
            verify(ns, ident, USAGE, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    payload = send.place(code, page, 3, 7)
    for at, cmd, active, stored in ((101, CONFIG, False, 0), (201, USAGE, False, 0),
                                    (301, USAGE, True, 0), (401, USAGE, True, 1),
                                    (501, USAGE, True, 17), (601, USAGE, True, 0),
                                    (701, USAGE, False, 0), (4064, CONFIG, True, 0)):
        page[at:at + SIZE] = record(cmd, active, stored)
    page[801:825] = page[3:27]
    calls = [
        (queue.CTL, (0, CONFIG, BASE + 101), 0), (queue.CTL, (0, USAGE, BASE + 201), 0),
        (queue.GET, (0, 0o600), 0), (queue.CTL, (97, USAGE, BASE + 301), 0),
        (send.SEND, (0, payload, 0, send.NOWAIT), 0),
        (queue.CTL | TAG, (TAG | 77, TAG | USAGE, BASE + 401), 0),
        (parent.RECEIVE, (0, BASE + 801, 16, 0, send.NOWAIT), 0),
        (send.SEND, (0, payload, 16, send.NOWAIT), 0),
        (queue.CTL, (0, USAGE, BASE + 501), 0),
        (parent.RECEIVE, (0, BASE + 801, 16, 7, send.NOWAIT), 16),
        (queue.CTL, (0, USAGE, BASE + 601), 0),
        (queue.CTL, (0, queue.REMOVE, 0), 0), (queue.CTL, (0, USAGE, BASE + 701), 0),
        (queue.GET, (0, 0), 1), (queue.CTL, (0, CONFIG, BASE + 4064), 1),
        (queue.CTL, (0, USAGE, BASE + 4065), -14), (queue.CTL, (MASK, USAGE, 0), -22),
        (queue.CTL, (1, queue.REMOVE, 0), 0),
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
    (output / "msg_info-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

