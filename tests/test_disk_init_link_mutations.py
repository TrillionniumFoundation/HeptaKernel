#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check chmod and truncate through linked RAM names against Linux."""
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
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_poll as ep
import test_disk_init_link_follow as parent
import test_disk_init_symlink as sy
import test_disk_init_proc_links as links
from test_disk_init_credential_guest import check
from build_disk_init_link_mutations import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD = create.CWD
TRUNCATE, CHMOD, FCHMODAT, FCHMODAT2 = 76, 90, 268, 452
NOFOLLOW = parent.NOFOLLOW
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


def arguments(nr, address, value, flags):
    if nr in (TRUNCATE, CHMOD):
        return address, value, MASK, MASK
    return TAG | CWD, address, value, TAG | flags


def verify(ns, nr, value, slot, *, flags=0, rc=0, libc=None, live=None, pos=11):
    ctx = bytearray(ns.ctx)
    page = bytearray(frames.PAGE)
    page[pos:pos + 2] = b"x\0"
    inode = 2 - slot
    data = sy.event.data_at(inode)
    mode_at = create.modes.MODES + 8 * (inode - 1)
    if not rc:
        if nr == TRUNCATE:
            epoch, old = struct.unpack_from("<2Q", ctx, data - 16)
            if value != old:
                struct.pack_into("<2Q", ctx, data - 16, epoch + 1, value)
                ctx[data + min(old, value):data + max(old, value)] = bytes(abs(value - old))
        else:
            struct.pack_into("<Q", ctx, mode_at, 0o100000 | (value & 0o1777))
    if libc:
        path = C.create_string_buffer(b"x")
        args = arguments(nr, C.addressof(path), value, flags)
        before = os.lstat("x")
        result = sem.syscall(libc, nr, *args)
        require(result == rc, f"Linux {nr} {value} flags {flags} got {result} expected {rc}")
        after = os.lstat("x")
        require(before.st_ino == after.st_ino and after.st_mode == sy.MODE and
                after.st_size == before.st_size, "Linux link changed")
        if live:
            stat = os.fstat(live.fileno())
            size, = struct.unpack_from("<Q", ctx, data - 8)
            mode, = struct.unpack_from("<Q", ctx, mode_at)
            require(stat.st_mode == mode and stat.st_size == size and
                    os.pread(live.fileno(), size + 1, 0) == ctx[data:data + size],
                    "Linux link target changed unexpectedly")
    sem.frame_check(ns, nr, arguments(nr, BASE + pos, value, flags), page, page, ctx, rc)


def exercise(ns, libc=None):
    for slot, nr in itertools.product((0, 1), (CHMOD, FCHMODAT, FCHMODAT2)):
        sy.setup(ns, (slot,))
        name = create.lifetime.NAMES[1 - slot]
        data = sy.event.data_at(2 - slot)
        start, = struct.unpack_from("<Q", ns.ctx, data - 8)
        sample = bytes((i % 251) + 1 for i in range(start))
        ns.ctx[data:data + start] = sample
        live = None
        if libc:
            live = open(name, "w+b", buffering=0)
            require(live.write(sample) == start, "short Linux fixture")
            os.fchmod(live.fileno(), (0o444, 0o777)[slot])
        try:
            sy.verify(ns, sy.SYMLINK, name, b"x", slot=slot, libc=libc)
            for mode in (0, 0o444, 0o755, 0o600):
                verify(ns, nr, TAG | mode, slot, libc=libc, live=live)
            verify(ns, FCHMODAT2, 0o111, slot, flags=NOFOLLOW, rc=-95, libc=libc, live=live)
            verify(ns, FCHMODAT2, 0o111, slot, flags=1, rc=-22, libc=libc, live=live)
            for size in (start, 31, 213, 4096, 0, 1):
                verify(ns, TRUNCATE, size, slot, libc=libc, live=live)
                links.verify(ns, links.READLINK, b"x", name, libc=libc)
            verify(ns, TRUNCATE, MASK, slot, rc=-22, libc=libc, live=live)
        finally:
            if live:
                live.close()
                Path("x").unlink(missing_ok=True)
                os.unlink(name)
    for target, expected in ((b"x", -40), (b"gone", -2)):
        sy.setup(ns, (0,))
        try:
            sy.verify(ns, sy.SYMLINKAT, target, b"x", libc=libc)
            for nr in (TRUNCATE, CHMOD, FCHMODAT, FCHMODAT2):
                verify(ns, nr, 0, 0, rc=expected, libc=libc)
            verify(ns, FCHMODAT2, 0, 0, flags=NOFOLLOW, rc=-95, libc=libc)
            verify(ns, TRUNCATE, MASK, 0, rc=-22, libc=libc)
        finally:
            if libc:
                Path("x").unlink(missing_ok=True)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for slot in (0, 1):
        sy.setup(ns, (slot,))
        name = b"/" + create.lifetime.NAMES[1 - slot]
        sy.verify(ns, sy.SYMLINK, name, b"x", slot=slot)
        for mode in range(0o1000):
            verify(ns, CHMOD, mode, slot, pos=4094)
        verify(ns, FCHMODAT, 0o400, slot)
        verify(ns, TRUNCATE, 0, slot, rc=-13)
        verify(ns, FCHMODAT2, 0o600, slot)
        verify(ns, TRUNCATE, 4097, slot, rc=-27)
        for length in (*range(32), 1023, 1024, 4095, 4096, 0):
            verify(ns, TRUNCATE, length, slot, pos=4094)
        links.verify(ns, links.READLINK, b"x", name)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    previous = os.getcwd()
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        os.chdir(tmp)
        try:
            exercise(ns, libc)
        finally:
            os.chdir(previous)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    page[341:485] = parent.record(parent.STAT, 2, 0o100600, 13)
    page[501:645] = parent.record(parent.LSTAT, 1, sy.MODE, 4)
    page[661:805] = parent.record(parent.STAT, 2, 0o100700, 0)
    page[831:835] = b"beta"
    calls = [
        (87, (BASE,), 0), (sy.SYMLINK, (BASE + 8, BASE), 0),
        (CHMOD | TAG, (BASE, 0o600), 0), (TRUNCATE, (BASE, 13), 0),
        (parent.STAT, (BASE, BASE + 341), 0),
        (FCHMODAT2, (CWD, BASE, 0o444, NOFOLLOW), -95),
        (parent.LSTAT, (BASE, BASE + 501), 0),
        (FCHMODAT, (CWD, BASE, 0o400), 0), (TRUNCATE, (BASE + 8, 1), -13),
        (FCHMODAT2, (CWD, BASE, 0o700, 0), 0),
        (TRUNCATE, (BASE, 0), 0), (parent.STAT, (BASE + 8, BASE + 661), 0),
        (links.READLINK, (BASE, BASE + 831, 8), 4),
        (87, (BASE + 8,), 0), (CHMOD, (BASE, 0o777), -2),
        (sy.SYMLINK, (BASE, BASE + 8), 0), (TRUNCATE, (BASE, 0), -40),
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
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
    (output / "link-mutations-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

