#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare self-directed rt_sigqueueinfo and rt_tgsigqueueinfo with Linux."""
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
import test_disk_init_pidfd_signal as sender
from test_disk_init_credential_guest import check
from build_disk_init_queued_signals import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
PROCESS, THREAD = 129, 297
LOW, ALLOWED = sender.LOW, sender.ALLOWED
DIRECT, LOCAL = sender.DIRECT, sender.LOCAL
OPTIONS, COMMANDS = sender.OPTIONS, sender.COMMANDS
METADATA = {*sender.METADATA, PROCESS, THREAD}
abi_checks = sender.abi_checks


def selector_checks(library):
    return sender.parent.selector_checks(library, extra=METADATA)


def record(nr, signo=0, pid=1, uid=0):
    code = -6 if nr == THREAD else 0
    return struct.pack("<IIi4xII104x", signo, 0, code, pid, uid)


def apply(ctx, nr, tgid, tid, sig, info, ptr):
    if not BASE <= ptr <= BASE + 3968:
        return -14
    if nr == THREAD and (not 0 < tgid < 1 << 31 or not 0 < tid < 1 << 31):
        return -22
    if tgid != 1 or tid != 1 or info[4:] != record(nr)[4:]:
        return -95
    return sender.post(ctx, sig, nr == THREAD)


def verify(ns, nr, sig, ptr=BASE + 3, *, tgid=1, tid=1, signo=0, byte=None, linux=None):
    ctx = bytearray(ns.ctx)
    page = bytearray(frames.PAGE)
    info = bytearray(record(nr, signo))
    if byte is not None:
        info[byte] ^= 1
    if BASE <= ptr <= BASE + 3968:
        page[ptr - BASE:ptr - BASE + 128] = info
    rc = apply(ctx, nr, tgid, tid, sig, info, ptr)
    if nr == THREAD:
        args = TAG | tgid, TAG | tid, TAG | sig, ptr
    else:
        args = TAG | tgid, TAG | sig, ptr, MASK
    if linux:
        require(tgid == tid == 1 and byte is None and rc != -95 and sig in (0, 10, 12, 65),
                "Linux queued signal scope")
        pid = os.getpid()
        image = record(nr, signo, pid, os.getuid())
        buf = C.create_string_buffer(image, 128)
        require(not ptr or BASE <= ptr <= BASE + 3968, "Linux record span")
        targets = (pid, pid) if nr == THREAD else (pid,)
        got = sem.syscall(linux, nr, *targets, TAG | sig, C.addressof(buf) if ptr else 0)
        require(got == rc and buf.raw == image,
                f"Linux queued signal {nr} {args} got {got} expected {rc}")
        mask, shared, local = sender.state(ctx)
        pending = sum(1 << (n - 1) for n in signal.sigpending())
        require(pending & mask == shared | local, "pending signals differ")
    sem.frame_check(ns, nr, args, page, page, ctx, rc)


def host_checks(path):
    ns = sem.fixture(path)
    for nr in (PROCESS, THREAD):
        for offset in range(4097):
            sender.update(ns.ctx, ALLOWED)
            verify(ns, nr, 10, BASE + offset)
        for byte in range(128):
            sender.update(ns.ctx, ALLOWED)
            verify(ns, nr, 12, byte=byte)
        for sig, tgid, tid, mask in itertools.product(
                (*range(66), LOW), (0, 1, 2, LOW), (0, 1, 2, LOW), (0, ALLOWED, MASK)):
            if nr == PROCESS and tid != 1:
                continue
            sender.update(ns.ctx, mask)
            verify(ns, nr, sig, tgid=tgid, tid=tid, signo=LOW)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = sem.fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    targets = {signal.SIGUSR1, signal.SIGUSR2}
    signal.pthread_sigmask(signal.SIG_BLOCK, targets)
    require(not signal.sigpending() & targets, "existing self signal")
    sender.update(ns.ctx, (1 << 9) | (1 << 11))
    for nr, sig, signo in itertools.product((PROCESS, THREAD), (0, 10, 12, 65), (0, 10, LOW)):
        for _ in range(2):
            verify(ns, nr, sig, signo=signo, linux=libc)
        sender.consume(ns, libc)
    for nr in (PROCESS, THREAD):
        verify(ns, nr, 10, 0, linux=libc)
    for nr, sig in ((PROCESS, 10), (THREAD, 12), (PROCESS, 12), (THREAD, 10)):
        verify(ns, nr, sig, linux=libc)
    sender.consume(ns, libc)
    require(not signal.sigpending() & targets, "unconsumed notifications")
    print(json.dumps(ns.calls))


def setup():
    code, page = queue.setup()
    for nr, at in ((PROCESS, 3), (THREAD, 203)):
        data = record(nr, 77)
        page[at:at + 128] = data
        code.extend([f"movl ${BASE + at:#x}, %edi", "movl $16, %ecx", "xorl %eax, %eax",
                     "rep stosq", f"movl $77, {BASE + at:#x}", f"movl $1, {BASE + at + 16:#x}"])
        if nr == THREAD:
            code.append(f"movl $-6, {BASE + at + 8:#x}")
    return code, page


def workload():
    code, page = setup()
    process, thread = BASE + 3, BASE + 203
    calls = [
        (PROCESS, (1, 0, 0), -14), (THREAD, (1, 1, 0, BASE + 3969), -14),
        (PROCESS | TAG, (TAG | 1, TAG, process), 0),
        (THREAD | TAG, (TAG | 1, TAG | 1, TAG, thread), 0),
        (PROCESS, (1, 65, process), -22), (THREAD, (1, 0, 0, thread), -22),
        (THREAD, (0, 1, 0, thread), -22), (PROCESS, (1, 10, process), -95),
        (THREAD, (1, 1, 12, thread), -95), (THREAD, (1, 1, 0, process), -95),
        (PROCESS, (1, 0, thread), -95), (PROCESS, (2, 0, process), -95),
    ]
    return queue.program(code, page, calls)


def blocked_workload():
    code, page = setup()
    bits = (1 << 9) | (1 << 11)
    code.extend([f"movq ${bits}, 0x600193", "movq $0, 0x6001a3", "movq $0, 0x6001ab"])
    struct.pack_into("<Q", page, 403, bits)
    page[419:435] = bytes(16)
    struct.pack_into("<QQQ", page, 451, bits, 1 << 9, 0)
    page[501:629] = record(THREAD, 12)
    page[701:829] = record(PROCESS, 10)
    mask, timeout = BASE + 403, BASE + 419
    calls = [
        (14, (2, mask, 0, 8), 0),
        (PROCESS, (1, 10, BASE + 3), 0), (PROCESS, (1, 10, BASE + 3), 0),
        (THREAD, (1, 1, 12, BASE + 203), 0), (THREAD, (1, 1, 12, BASE + 203), 0),
        (127, (BASE + 451, 8), 0),
        (128, (mask, BASE + 501, timeout, 8), 12), (127, (BASE + 459, 8), 0),
        (128, (mask, BASE + 701, timeout, 8), 10), (127, (BASE + 467, 8), 0),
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
    (output / "queued_signals-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

