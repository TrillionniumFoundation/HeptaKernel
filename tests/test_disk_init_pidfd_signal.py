#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise pidfd_send_signal against blocked Linux self signals."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
import signal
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
import test_disk_init_process_advice as parent
from test_disk_init_credential_guest import check
from build_disk_init_pidfd_signal import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SEND, STATE = 424, 119568
SELF, GROUP, LOW = parent.SELF, parent.GROUP, parent.LOW
SIGNALS = (1, 2, 10, 12, 13, 14, 15)
ALLOWED = sum(1 << (sig - 1) for sig in SIGNALS)
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA = {*parent.METADATA, SEND}
abi_checks = parent.abi_checks


def selector_checks(library):
    return parent.selector_checks(library, extra=METADATA)


def state(ctx):
    return struct.unpack_from("<QQQ", ctx, STATE)


def update(ctx, blocked, shared=0, local=0):
    struct.pack_into("<QQQ", ctx, STATE, blocked, shared, local)


def post(ctx, sig, private):
    if sig > 64:
        return -22
    if not sig:
        return 0
    mask, shared, local = state(ctx)
    if mask & (1 << 8 | 1 << 18) or (shared | local) & ~mask:
        return -5
    bit = 1 << (sig - 1)
    if not (bit & mask & ALLOWED):
        return -95
    if private:
        local |= bit
    else:
        shared |= bit
    update(ctx, mask, shared, local)
    return 0


def apply(ctx, page, fd, sig, info, flags):
    if flags not in (0, 1, 2, 4):
        return -22
    if fd not in (SELF, GROUP):
        return -9
    if info:
        if not BASE <= info <= BASE + 3968:
            return -14
        signum, = struct.unpack_from("<I", page, info - BASE)
        return -95 if sig == signum else -22
    if flags == 4:
        return -95
    return post(ctx, sig, flags == 1 or (not flags and fd == SELF))


def verify(ns, fd, sig, flags=0, info=0, *, signum=0, linux=None):
    ctx = bytearray(ns.ctx)
    page = bytearray(frames.PAGE)
    if BASE <= info <= BASE + 3968:
        struct.pack_into("<I", page, info - BASE, signum)
    rc = apply(ctx, page, fd, sig, info, flags)
    args = TAG | fd, TAG | sig, info, TAG | flags
    if linux:
        require(not info and flags != 4 and sig in (0, 10, 12, 65) and rc != -95,
                "Linux self send scope")
        got = sem.syscall(linux, SEND, *args)
        require(got == rc, f"Linux pidfd_send_signal {args} got {got} expected {rc}")
        mask, shared, local = state(ctx)
        pending = sum(1 << (n - 1) for n in signal.sigpending())
        require(pending & mask == shared | local, "pending signals differ")
    sem.frame_check(ns, SEND, args, page, page, ctx, rc)


def host_checks(path):
    ns = sem.fixture(path)
    for fd, sig, flags, mask in itertools.product(
            (SELF, GROUP, LOW, 0), (*range(66), LOW), (0, 1, 2, 3, 4, 5, 8, LOW),
            (ALLOWED, 0, 1 << 9, 1 << 8, MASK)):
        update(ns.ctx, mask)
        verify(ns, fd, sig, flags)
    for offset in range(4097):
        update(ns.ctx, ALLOWED)
        verify(ns, SELF, 10, info=BASE + offset, signum=10)
        verify(ns, GROUP, 12, info=BASE + offset, signum=10)
    for existing in ((0, 1, 0), (0, 0, 1), (ALLOWED, 3, 0)):
        update(ns.ctx, *existing)
        for sig, fd in itertools.product(SIGNALS, (SELF, GROUP)):
            verify(ns, fd, sig)
    return dict(frames=ns.calls)


def consume(ns, libc):
    mask, shared, local = state(ns.ctx)
    while shared or local:
        pending = local or shared
        bit = pending & -pending
        sig = bit.bit_length()
        raw = C.create_string_buffer(128)
        wanted, timeout = C.c_uint64(mask), (C.c_uint64 * 2)()
        result = sem.syscall(libc, 128, C.addressof(wanted), C.addressof(raw),
                             C.addressof(timeout), 8)
        signum, error, code, pid, uid = struct.unpack_from("<iii4xII", raw.raw)
        require((result, signum, error, code, pid, uid) ==
                (sig, sig, 0, -6 if local else 0, os.getpid(), os.getuid()),
                "Linux self signal origin or scope")
        if local:
            local &= ~bit
        else:
            shared &= ~bit
    update(ns.ctx, mask)


def linux_child(path):
    ns = sem.fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    targets = {signal.SIGUSR1, signal.SIGUSR2}
    signal.pthread_sigmask(signal.SIG_BLOCK, targets)
    require(not signal.sigpending() & targets, "existing self signal")
    update(ns.ctx, (1 << 9) | (1 << 11))
    for fd, flags, sig in itertools.product((SELF, GROUP, LOW), (0, 1, 2, 3, 5, LOW), (0, 65)):
        verify(ns, fd, sig, flags, linux=libc)
    for fd, flags, sig in itertools.product((SELF, GROUP), (0, 1, 2), (10, 12)):
        for _ in range(2):
            verify(ns, fd, sig, flags, linux=libc)
        consume(ns, libc)
    for fd, sig in ((GROUP, 10), (SELF, 12), (GROUP, 12), (SELF, 10)):
        verify(ns, fd, sig, linux=libc)
    consume(ns, libc)
    require(not signal.sigpending() & targets, "unconsumed notifications")
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    code.append("movl $10, 0x600003")
    struct.pack_into("<I", page, 3, 10)
    calls = [
        (SEND, (LOW, 0, 0, 0), -9), (SEND, (LOW, 0, 0, 3), -22),
        (SEND, (SELF, 0, 0, 0), 0), (SEND, (GROUP, 0, 0, 0), 0),
        (SEND | TAG, (TAG | GROUP, TAG, 0, TAG | 1), 0),
        (SEND, (SELF, 0, 0, 2), 0), (SEND, (SELF, 0, 0, 4), -95),
        (SEND, (GROUP, 65, 0, 0), -22), (SEND, (SELF, 10, 0, 0), -95),
        (SEND, (GROUP, 12, BASE + 3969, 0), -14),
        (SEND, (GROUP, 12, BASE + 3, 0), -22),
        (SEND, (SELF, 10, BASE + 3, 0), -95),
    ]
    return queue.program(code, page, calls)


def blocked_workload():
    code, page = queue.setup()
    bits = (1 << 9) | (1 << 11)
    code.extend([f"movq ${bits}, 0x600003", "movq $0, 0x600019", "movq $0, 0x600021"])
    struct.pack_into("<Q", page, 3, bits)
    page[25:41] = bytes(16)
    struct.pack_into("<QQQ", page, 51, bits, 1 << 9, 0)
    mask, timeout = BASE + 3, BASE + 25
    calls = [
        (14, (2, mask, 0, 8), 0),
        (SEND, (SELF, 10, 0, 2), 0), (SEND, (GROUP, 10, 0, 0), 0),
        (SEND, (GROUP, 12, 0, 1), 0), (SEND, (SELF, 12, 0, 0), 0),
        (127, (BASE + 51, 8), 0),
        (128, (mask, 0, timeout, 8), 12), (127, (BASE + 59, 8), 0),
        (128, (mask, 0, timeout, 8), 10), (127, (BASE + 67, 8), 0),
        (128, (mask, 0, timeout, 8), -11), (14, (1, mask, 0, 8), 0),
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
    (output / "pidfd_signal-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

