#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check typed messages, byte limits, permission checks and queue removal."""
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
import test_disk_init_msg_queue as parent
from test_disk_init_credential_guest import check
from build_disk_init_msg_send import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SEND, NOWAIT = 69, 0o4000
PAYLOAD = bytes((127 + i * 43) % 256 for i in range(16))
DIRECT, LOCAL = {*parent.DIRECT, SEND}, {*parent.LOCAL, SEND}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def apply(ctx, page, first, ptr, size, flags):
    offset = ptr - BASE
    if not 0 <= offset <= 4088:
        return -14
    kind, = struct.unpack_from("<q", page, offset)
    if first >= 1 << 31 or size > parent.LIMIT or kind < 1:
        return -22
    if offset + size > 4088:
        return -14
    ident, mode, cap, stored, sent, read, key = parent.state(ctx)
    if not parent.valid(ctx):
        return -5
    if ident != first or not mode:
        return -22
    if not mode & 0o200:
        return -13
    if max(0, stored - 1) + size > cap or 1 + bool(stored) > cap:
        return -11 if flags & NOWAIT else -95
    if stored:
        return -95
    data = page[offset + 8:offset + 8 + size]
    struct.pack_into("<q", ctx, parent.TYPE, kind)
    ctx[parent.HEAD:parent.HEAD + min(8, size)] = data[:8]
    ctx[parent.TAIL:parent.TAIL + max(0, size - 8)] = data[8:]
    parent.update(ctx, ident, mode, cap, size + 1, 1, read, key)
    return 0


def send(ns, first, kind, size, *, ptr=BASE + 3, flags=NOWAIT, linux=None):
    page = bytearray(frames.PAGE)
    offset = ptr - BASE
    if 0 <= offset <= 4088:
        struct.pack_into("<q", page, offset, kind)
        n = min(len(PAYLOAD), size, 4088 - offset)
        page[offset + 8:offset + 8 + n] = PAYLOAD[:n]
    ctx = bytearray(ns.ctx)
    rc = apply(ctx, page, first, ptr, size, flags)
    args = TAG | first, ptr, size, TAG | flags
    if linux:
        libc, real = linux
        require(first == parent.state(ctx)[0] and flags & NOWAIT and rc != -95, "Linux send")
        require(size <= 16 and (ptr == 0 or 0 <= offset <= 4088 - size), "Linux bounds")
        data = C.create_string_buffer(bytes(page), len(page))
        address = C.addressof(data) + offset if ptr else 0
        got = sem.syscall(libc, SEND, TAG | real, address, size, TAG | flags)
        require(got == rc and data.raw == page, f"Linux msgsnd {args} got {got} expected {rc}")
    sem.frame_check(ns, SEND, args, page, page, ctx, rc)
    return rc


def fresh(ns, mode=0o600, cap=16):
    parent.update(ns.ctx, 0, 512 | mode, cap)
    parent.clear(ns.ctx)


def host_checks(path):
    ns = parent.fixture(path)
    for mode, cap, kind, size, flags in itertools.product(
            (0, 0o200, 0o400, 0o600), (0, 1, 7, 16), (0, -1, 1, (1 << 63) - 1),
            (0, 1, 7, 8, 9, 16, 17, MASK), (0, NOWAIT)):
        fresh(ns, mode, cap)
        send(ns, 0, kind, size, flags=flags)
        send(ns, 0, 1, 1, flags=flags)
        parent.verify(ns, parent.CTL, 0, parent.ANY)
        parent.verify(ns, parent.CTL, 0, parent.REMOVE)
    for offset in range(4097):
        fresh(ns)
        send(ns, 0, 0x1234567800000001, 16, ptr=BASE + offset)
    for ident, ptr in itertools.product((0, 1, parent.LOW), (0, BASE - 1, BASE, MASK)):
        parent.update(ns.ctx, 0, 512, 17)
        send(ns, ident, 1, 0, ptr=ptr)
        fresh(ns)
        send(ns, ident, 1, 0, ptr=ptr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = parent.fixture(path)
    for size in range(17):
        with parent.private_queue(ns) as (ident, linux):
            cap = max(1, size)
            parent.verify(ns, parent.CTL, ident, parent.SET, cap=cap, linux=linux)
            for kind in (0, -1):
                send(ns, ident, kind, size, linux=linux)
            send(ns, ident, 1, size, ptr=0, linux=linux)
            send(ns, ident, (1 << 63) - 1, size, ptr=BASE + 4088 - size, linux=linux)
            send(ns, ident, 1, 1, linux=linux)
            parent.verify(ns, parent.CTL, ident, parent.STAT, linux=linux)
    print(json.dumps(ns.calls))


def place(code, page, offset, kind):
    data = struct.pack("<q", kind) + PAYLOAD
    page[offset:offset + len(data)] = data
    for at in range(0, len(data), 8):
        word, = struct.unpack_from("<Q", data, at)
        code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + offset + at:#x}"])
    return BASE + offset


def workload():
    code, page = parent.setup()
    good = place(code, page, 3, 0x4000000000000701)
    bad = place(code, page, 51, -1)
    parent.configure(code, page, 101, 0o600, 7)
    parent.configure(code, page, 251, 0o400, 1)
    for offset, ident, cap, size in ((401, 0, 16, 17), (601, 0, 7, 17), (801, 1, 16, 1)):
        page[offset:offset + parent.SIZE] = parent.record(ident, 0o600, cap, size, 1)
    calls = [
        (SEND, (0, 0, 17, NOWAIT), -14), (SEND, (0, good, 16, NOWAIT), -22),
        (parent.GET, (0, 0o600), 0), (SEND, (0, bad, 0, NOWAIT), -22),
        (SEND, (0, good, 17, NOWAIT), -22),
        (SEND | TAG, (TAG, good, 16, TAG | NOWAIT), 0),
        (parent.CTL, (0, parent.STAT, BASE + 401), 0),
        (SEND, (0, good, 1, NOWAIT), -11), (SEND, (0, good, 1, 0), -95),
        (parent.CTL, (0, parent.SET, BASE + 101), 0),
        (parent.CTL, (0, parent.STAT, BASE + 601), 0),
        (parent.CTL, (0, parent.REMOVE, MASK), 0), (parent.GET, (0, 0o600), 1),
        (SEND, (0, good, 0, NOWAIT), -22), (SEND, (1, good, 0, 0), 0),
        (parent.CTL, (1, parent.STAT, BASE + 801), 0),
        (parent.CTL, (1, parent.SET, BASE + 251), 0),
        (SEND, (1, good, 0, NOWAIT), -13), (parent.CTL, (1, parent.REMOVE, 0), 0),
    ]
    return parent.program(code, page, calls)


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
    (output / "msg_send-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

