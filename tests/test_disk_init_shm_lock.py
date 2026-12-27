#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check System V segment lock accounting against RLIMIT_MEMLOCK."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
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
import test_disk_init_accounting_ops as tasks
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_shm_segment as shm
import test_disk_init_sem_key as parent
import test_disk_init_memlock_limit as limits
from test_disk_init_credential_guest import check
from build_disk_init_shm_lock import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
LOCK, UNLOCK, LOCKED = 11, 12, 0o2000
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def apply(ctx, first, cmd):
    ident, mode, size, key = shm.state(ctx)
    if not shm.valid(ident, mode & ~LOCKED, size, key) or mode == LOCKED:
        return -5
    if not mode or first != ident:
        return -22
    if cmd == LOCK:
        soft, hard = limits.limits(ctx)
        if not 0 <= soft <= hard <= 4096:
            return -5
        if not soft:
            return -1
        if soft < 4096 and not mode & LOCKED:
            return -12
        shm.update(ctx, ident, mode | LOCKED, size, key)
    else:
        shm.update(ctx, ident, mode & ~LOCKED, size, key)
    return 0


def verify(ns, first, cmd, *, linux=None):
    ctx = bytearray(ns.ctx)
    rc = apply(ctx, first, cmd)
    args = TAG | first, TAG | cmd, MASK, MASK
    if linux:
        libc, real = linux
        require(first == shm.state(ns.ctx)[0] and cmd in (LOCK, UNLOCK), "Linux lock request")
        got = sem.syscall(libc, shm.CTL, TAG | real, TAG | cmd, MASK)
        require(got == rc, f"Linux segment lock {cmd} got {got} expected {rc}")
    sem.frame_check(ns, shm.CTL, args, frames.PAGE, frames.PAGE, ctx, rc)


def status(ns, *, linux=None):
    ident, mode, size, key = shm.state(ns.ctx)
    page = bytearray(frames.PAGE)
    data = shm.record(ident, mode, size, key)
    struct.pack_into("<I", data, 20, mode & ~512)
    page[3:3 + len(data)] = data
    args = TAG | ident, TAG | shm.ANY, BASE + 3, MASK
    if linux:
        libc, real = linux
        buf = C.create_string_buffer(shm.SIZE)
        got = sem.syscall(libc, shm.CTL, real, shm.ANY, C.addressof(buf))
        actual = struct.unpack_from("<I", buf.raw, 20)[0]
        require(got == real and actual == mode & ~512, "Linux SHM_LOCKED bit or permissions")
    sem.frame_check(ns, shm.CTL, args, frames.PAGE, page, bytearray(ns.ctx), ident)


def change(ns, cmd, mode=0):
    ctx = bytearray(ns.ctx)
    ident, old, size, key = shm.state(ctx)
    page = bytearray(frames.PAGE)
    if cmd == shm.SET:
        struct.pack_into("<II", page, 7, 0, 0)
        struct.pack_into("<I", page, 23, mode)
        shm.update(ctx, ident, (old & LOCKED) | 512 | (mode & 511), size, key)
    else:
        shm.update(ctx, ident + 1, 0, 0, 0)
    args = TAG | ident, TAG | cmd, BASE + 3, MASK
    sem.frame_check(ns, shm.CTL, args, page, page, ctx, 0)


def host_checks(path):
    ns = shm.fixture(path)
    for size, soft, held in itertools.product((1, 17, 4096), range(0, 4097, 7), (0, LOCKED)):
        limits.prepare(ns, soft=soft)
        shm.update(ns.ctx, 0, 0o1600 | held, size, 0)
        verify(ns, 0, LOCK)
        status(ns)
        change(ns, shm.SET, soft)
        status(ns)
        verify(ns, 0, UNLOCK)
        change(ns, shm.REMOVE)
    for soft, hard, first in itertools.product((0, 1, 4095, 4096), (0, 1, 4096), (0, 1, shm.LOW)):
        limits.prepare(ns, soft=soft, hard=hard)
        shm.update(ns.ctx, 0, 0o1600, 4096, 87)
        verify(ns, first, LOCK)
        verify(ns, first, LOCK)
        verify(ns, first, UNLOCK)
        verify(ns, first, UNLOCK)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = shm.fixture(path)
    before = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    require(before[1] == resource.RLIM_INFINITY or before[1] >= 4096, "Linux lock hard limit")
    try:
        for length in (1, 4096):
            with shm.segment(ns, length) as (ident, key, linux):
                for soft, cmd in ((0, LOCK), (1, LOCK), (4095, LOCK), (4096, LOCK), (4096, LOCK),
                                  (1, LOCK), (0, LOCK), (0, UNLOCK), (0, UNLOCK)):
                    resource.setrlimit(resource.RLIMIT_MEMLOCK, (soft, before[1]))
                    limits.prepare(ns, soft=soft)
                    verify(ns, ident, cmd, linux=linux)
                    status(ns, linux=linux)
    finally:
        resource.setrlimit(resource.RLIMIT_MEMLOCK, before)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    for offset, soft in ((3, 0), (23, 4095), (43, 4096)):
        code.extend([f"movq ${soft}, {BASE + offset:#x}", f"movq $4096, {BASE + offset + 8:#x}"])
        struct.pack_into("<QQ", page, offset, soft, 4096)
    queue.configure(code, page, 101, 0o400, 0)
    for offset, mode in ((401, 0o600 | LOCKED), (601, 0o400 | LOCKED), (801, 0o400)):
        data = shm.record(0, mode, 1, 0)
        struct.pack_into("<I", data, 20, mode)
        page[offset:offset + shm.SIZE] = data
    no = (limits.SET, (limits.MEMLOCK, BASE + 3), 0)
    small = (limits.SET, (limits.MEMLOCK, BASE + 23), 0)
    full = (limits.SET, (limits.MEMLOCK, BASE + 43), 0)
    lock = (shm.CTL, (0, LOCK, MASK), 0)
    calls = [
        (shm.GET, (0, 1, 0o600), 0), no, (shm.CTL, (0, LOCK, 0), -1),
        small, (shm.CTL, (0, LOCK, 0), -12), full, lock,
        (shm.CTL | TAG, (TAG, TAG | shm.STAT, BASE + 401), 0),
        (shm.CTL, (0, shm.SET, BASE + 101), 0), small, lock,
        (shm.CTL, (0, shm.STAT, BASE + 601), 0), no, (shm.CTL, (0, LOCK, 0), -1),
        (shm.CTL, (0, UNLOCK, MASK), 0), (shm.CTL, (0, shm.STAT, BASE + 801), 0),
        full, lock, (shm.CTL, (0, shm.REMOVE, 0), 0), (shm.CTL, (0, UNLOCK, 0), -22),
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
    (output / "shm_lock-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

