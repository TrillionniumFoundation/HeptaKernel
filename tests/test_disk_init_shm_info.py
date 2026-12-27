#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check shared memory namespace limits and reservation counters."""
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
import test_disk_init_shm_segment as parent
from test_disk_init_credential_guest import check
from build_disk_init_shm_info import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
CONFIG, USAGE = 3, 14
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def record(cmd, active):
    if cmd == CONFIG:
        return struct.pack("<5Q32x", 4096, 1, 1, 1, 1)
    return struct.pack("<I4x5Q", int(active), int(active), 0, 0, 0, 0)


def verify(ns, first, cmd, arg=BASE + 3, *, linux=None):
    page = bytearray(frames.PAGE)
    ctx, expected = bytearray(ns.ctx), page.copy()
    ident, mode, length, key = parent.state(ctx)
    at = arg - BASE
    info = record(cmd, bool(mode))
    size = len(info)
    if not parent.valid(ident, mode, length, key):
        rc = -5
    elif first >= 1 << 31:
        rc = -22
    elif not 0 <= at <= 4096 - size:
        rc = -14
    else:
        expected[at:at + size] = info
        rc = (ident & 32767) if mode else 0
    args = TAG | first, TAG | cmd, arg, MASK
    if linux:
        libc, real = linux
        require(0 <= at <= 4096 - size or not arg, "Linux request")
        data = C.create_string_buffer(bytes(page), len(page))
        ptr = C.addressof(data) + at if arg else 0
        got = sem.syscall(libc, parent.CTL, args[0], args[1], ptr)
        if rc < 0:
            require(got == rc and page == data.raw, f"Linux info {got} expected {rc}")
        else:
            require(got >= (real & 32767), "Linux last index excludes private segment")
            host = expected.copy()
            if cmd == CONFIG:
                max_size, minimum, ids, per_task, pages = struct.unpack_from("<5Q", data.raw, at)
                require(max_size >= length >= minimum == 1 and ids == per_task > 0 and pages > 0,
                        "Linux IPC_INFO limits")
                struct.pack_into("<5Q", host, at, max_size, 1, ids, ids, pages)
            else:
                ids, total, rss, swapped = struct.unpack_from("<I4x3Q", data.raw, at)
                require(1 <= ids <= total and rss + swapped <= total, "Linux SHM_INFO usage")
                struct.pack_into("<I4x3Q", host, at, ids, total, rss, swapped)
            require(data.raw == host, "Linux info fields or extent")
    sem.frame_check(ns, parent.CTL, args, page, expected, ctx, rc)


def host_checks(path):
    ns = parent.fixture(path)
    for cmd, offset in itertools.product((CONFIG, USAGE), range(4097)):
        verify(ns, 0, cmd, BASE + offset)
    for ident, mode, cmd, first in itertools.product(
            (0, 1, 32767, 32768, 65543, 0x7fffffff), (0, 511, 512, 1023),
            (CONFIG, USAGE), (1, 0x7fffffff, 0x80000000, parent.LOW)):
        parent.update(ns.ctx, ident, mode, 4096 if mode else 0, 0)
        for arg in (0, BASE - 1, BASE, BASE + 3, BASE + 4024, BASE + 4048, MASK):
            verify(ns, first, cmd, arg)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = parent.fixture(path)
    for length in (1, 4095, 4096):
        with parent.segment(ns, length) as (ident, key, linux):
            for first, cmd in itertools.product(
                    (0, 17, 0x7fffffff, 0x80000000, parent.LOW), (CONFIG, USAGE)):
                for arg in (0, BASE, BASE + 3, BASE + 4096 - len(record(cmd, True))):
                    verify(ns, first, cmd, arg, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    for at, cmd, active in ((3, CONFIG, False), (101, USAGE, False), (201, USAGE, True),
                            (301, USAGE, False), (401, CONFIG, True), (4048, USAGE, True)):
        data = record(cmd, active)
        page[at:at + len(data)] = data
    calls = [
        (parent.CTL, (0, CONFIG, BASE + 3), 0), (parent.CTL, (0, USAGE, BASE + 101), 0),
        (parent.GET, (0, 1, 0), 0),
        (sem.GET, (0, 1, 0o600), 0), (queue.GET, (0, 0o600), 0),
        (parent.CTL | TAG, (TAG | 77, TAG | USAGE, BASE + 201), 0),
        (parent.CTL, (0, parent.REMOVE, 0), 0), (parent.CTL, (0, USAGE, BASE + 301), 0),
        (parent.GET, (0, 4096, 0), 1), (parent.CTL, (0, CONFIG, BASE + 401), 1),
        (queue.CTL, (0, queue.REMOVE, 0), 0), (sem.CTL, (0, 0, sem.REMOVE, 0), 0),
        (parent.CTL, (0, CONFIG, BASE + 4025), -14), (parent.CTL, (0, USAGE, BASE + 4048), 1),
        (parent.CTL, (0, USAGE, BASE + 4049), -14), (parent.CTL, (MASK, USAGE, 0), -22),
        (parent.CTL, (1, parent.REMOVE, 0), 0),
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
    (output / "shm_info-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

