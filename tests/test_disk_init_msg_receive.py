#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare queue selection, truncation, failed copyout and dequeue."""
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
import test_disk_init_msg_send as parent
from test_disk_init_credential_guest import check
from build_disk_init_msg_receive import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
RECEIVE, NOWAIT = 70, parent.NOWAIT
NOERROR, EXCEPT, COPY = 0o10000, 0o20000, 0o40000
DIRECT, LOCAL = {*parent.DIRECT, RECEIVE}, {*parent.LOCAL, RECEIVE}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL,
                                 options=OPTIONS, commands=COMMANDS)


def apply(ctx, page, first, ptr, size, target, flags):
    if first >= 1 << 31 or size >= 1 << 63:
        return -22
    if flags & COPY:
        return -22 if flags & EXCEPT or not flags & NOWAIT else -95
    ident, mode, cap, stored, sent, read, key = queue.state(ctx)
    if not queue.valid(ctx):
        return -5
    if ident != first or not mode:
        return -22
    if not mode & 0o400:
        return -13
    kind, = struct.unpack_from("<q", ctx, queue.TYPE)
    if target < 0:
        matches = kind <= -target
    elif target == 0:
        matches = True
    else:
        matches = kind != target if flags & EXCEPT else kind == target
    if not stored or not matches:
        return -42 if flags & NOWAIT else -95
    if size < stored - 1 and not flags & NOERROR:
        return -7
    data = ctx[queue.HEAD:queue.HEAD + 8] + ctx[queue.TAIL:queue.TAIL + 8]
    count = min(size, stored - 1)
    queue.clear(ctx)
    queue.update(ctx, ident, mode, cap, 0, sent, 1, key)
    offset = ptr - BASE
    if not 0 <= offset <= 4088:
        return -14
    struct.pack_into("<q", page, offset, kind)
    copied = min(count, 4088 - offset)
    page[offset + 8:offset + 8 + copied] = data[:copied]
    return count if count == copied else -14


def receive(ns, first, target, size, *, ptr=BASE + 3, flags=NOWAIT, linux=None):
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    rc = apply(ctx, page, first, ptr, size, target, flags)
    args = TAG | first, ptr, size, target & MASK, TAG | flags
    if linux:
        libc, real = linux
        require(first == queue.state(ctx)[0] and flags & NOWAIT and rc != -95, "Linux receive")
        require(not ptr or BASE <= ptr <= BASE + 4072, "Linux output bounds")
        data = C.create_string_buffer(bytes(frames.PAGE), len(page))
        address = C.addressof(data) + ptr - BASE if ptr else 0
        got = sem.syscall(libc, RECEIVE, TAG | real, address, size, target & MASK, TAG | flags)
        require(got == rc and data.raw == page,
                f"Linux msgrcv {args} got {got} expected {rc}")
    sem.frame_check(ns, RECEIVE, args, frames.PAGE, page, ctx, rc)
    return rc


def fixture(ns, size, kind=7, mode=0o600):
    parent.fresh(ns)
    parent.send(ns, 0, kind, size)
    queue.update(ns.ctx, 0, 512 | mode, 16, size + 1, 1)


def host_checks(path):
    ns = queue.fixture(path)
    for mode, size, target, flags in itertools.product(
            (0, 0o200, 0o400, 0o600), (0, 1, 8, 16, MASK),
            (-(1 << 63), -8, -7, -6, 0, 6, 7, 8, (1 << 63) - 1),
            (0, NOWAIT, NOWAIT | EXCEPT, NOWAIT | NOERROR, NOWAIT | EXCEPT | NOERROR,
             COPY, COPY | EXCEPT | NOWAIT)):
        fixture(ns, 8, mode=mode)
        receive(ns, 0, target, size, flags=flags)
    for offset in range(4097):
        fixture(ns, 16, (1 << 63) - 1)
        receive(ns, 0, -(1 << 63), 16, ptr=BASE + offset)
    for ident, ptr in itertools.product((0, 1, queue.LOW), (0, BASE - 1, BASE, MASK)):
        parent.fresh(ns)
        receive(ns, ident, 0, 16, ptr=ptr)
        queue.update(ns.ctx, 0, 512, 16, 1)
        receive(ns, ident, 0, 16, ptr=ptr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = queue.fixture(path)
    with queue.private_queue(ns) as (ident, linux):
        for size in range(17):
            kind = 0x100000001 + size
            parent.send(ns, ident, kind, size, linux=linux)
            for target, flags in ((kind + 1, 0), (-kind + 1, 0), (kind, EXCEPT)):
                receive(ns, ident, target, 16, flags=NOWAIT | flags, linux=linux)
            if size:
                receive(ns, ident, kind, size - 1, linux=linux)
            target = (0, kind, -kind, -(1 << 63))[size % 4]
            receive(ns, ident, target, 16, ptr=BASE + 4072, linux=linux)
            queue.verify(ns, queue.CTL, ident, queue.STAT, linux=linux)
            receive(ns, ident, 0, 16, linux=linux)
            parent.send(ns, ident, kind, size, linux=linux)
            receive(ns, ident, kind + 1, size // 2, flags=NOWAIT | EXCEPT | NOERROR, linux=linux)
        parent.send(ns, ident, 1, 1, linux=linux)
        receive(ns, ident, 0, 1, ptr=0, linux=linux)
        queue.verify(ns, queue.CTL, ident, queue.STAT, linux=linux)
        receive(ns, ident, 0, 1, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    kind = 0x1234567800000007
    message = parent.place(code, page, 3, kind)
    for at, count in ((201, 16), (401, 5), (601, 0)):
        struct.pack_into("<q", page, at, kind)
        page[at + 8:at + 8 + count] = parent.PAYLOAD[:count]
    page[801:801 + queue.SIZE] = queue.record(0, 0o600, 16, 0, 1, 1)
    put = (parent.SEND, (0, message, 16, NOWAIT), 0)
    empty = (RECEIVE, (0, 0, 1, 0, NOWAIT), -42)
    calls = [
        (queue.GET, (0, 0o600), 0), empty, put,
        (RECEIVE, (0, BASE + 201, 16, kind + 1, NOWAIT), -42),
        (RECEIVE, (0, BASE + 201, 16, kind, NOWAIT | EXCEPT), -42),
        (RECEIVE, (0, BASE + 201, 15, 0, NOWAIT), -7),
        (RECEIVE | TAG, (TAG, BASE + 201, 16, -kind & MASK, TAG | NOWAIT), 16),
        empty, put, (RECEIVE, (0, BASE + 401, 5, kind + 1, NOWAIT | EXCEPT | NOERROR), 5),
        (parent.SEND, (0, message, 0, NOWAIT), 0),
        (RECEIVE, (0, BASE + 601, 0, 1 << 63, NOWAIT), 0), put,
        (RECEIVE, (0, 0, 16, 0, NOWAIT), -14), empty,
        (queue.CTL, (0, queue.STAT, BASE + 801), 0),
        (RECEIVE, (0, 0, 1, 0, 0), -95),
        (RECEIVE, (0, 0, 1, 0, COPY), -22),
        (RECEIVE, (0, 0, 1, 0, COPY | EXCEPT | NOWAIT), -22),
        (queue.CTL, (0, queue.REMOVE, 0), 0), (RECEIVE, (0, 0, 1, 0, NOWAIT), -22),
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
    (output / "msg_receive-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

