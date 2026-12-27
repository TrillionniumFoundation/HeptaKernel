#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check non-destructive queue copies and ordinal selection."""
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
import test_disk_init_msg_receive as receive
import test_disk_init_msg_info as parent
from test_disk_init_credential_guest import check
from build_disk_init_msg_copy import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
COPY = receive.COPY | send.NOWAIT
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
selector_checks = parent.selector_checks
abi_checks = parent.abi_checks


def apply(ctx, page, first, offset, ordinal, size, flags):
    if first >= 1 << 31 or size >= 1 << 63:
        return -22
    if not flags & send.NOWAIT or flags & receive.EXCEPT:
        return -22
    if size and not 0 <= offset <= 4096 - min(size, queue.LIMIT):
        return -14
    ident, mode, cap, stored, sent, read, key = queue.state(ctx)
    if not queue.valid(ctx):
        return -5
    if ident != first or not mode:
        return -22
    if not mode & 0o400:
        return -13
    if ordinal or not stored:
        return -42
    count = stored - 1
    if size < count:
        return -22 if flags & receive.NOERROR else -7
    if not 0 <= offset <= 4088:
        return -14
    page[offset:offset + 8] = ctx[queue.TYPE:queue.TYPE + 8]
    data = ctx[queue.HEAD:queue.HEAD + 8] + ctx[queue.TAIL:queue.TAIL + 8]
    copied = min(count, 4088 - offset)
    page[offset + 8:offset + 8 + copied] = data[:copied]
    return count if count == copied else -14


def peek(ns, first, ordinal, size, *, ptr=BASE + 7, flags=COPY, linux=None):
    require(flags & receive.COPY, "copy operation")
    ctx, page = bytearray(ns.ctx), bytearray(frames.PAGE)
    rc = apply(ctx, page, first, ptr - BASE, ordinal, size, flags)
    args = TAG | first, ptr, size, ordinal & MASK, TAG | flags
    if linux:
        libc, real = linux
        require(first == queue.state(ctx)[0] and flags & send.NOWAIT, "Linux copy")
        require(not ptr or BASE <= ptr <= BASE + 4072, "Linux bounds")
        data = C.create_string_buffer(bytes(frames.PAGE), len(page))
        address = C.addressof(data) + ptr - BASE if ptr else 0
        got = sem.syscall(libc, receive.RECEIVE, TAG | real, address, *args[2:])
        require(got == rc and data.raw == page,
                f"Linux MSG_COPY {args} got {got} expected {rc}")
    sem.frame_check(ns, receive.RECEIVE, args, frames.PAGE, page, ctx, rc)


def host_checks(path):
    ns = queue.fixture(path)
    for mode, ordinal, size, flags in itertools.product(
            (0, 0o200, 0o400, 0o600), (-1, 0, 1, (1 << 63) - 1),
            (0, 1, 8, 16, 17, MASK),
            (receive.COPY, COPY, COPY | receive.EXCEPT, COPY | receive.NOERROR)):
        receive.fixture(ns, 8, mode=mode)
        peek(ns, 0, ordinal, size, flags=flags)
    receive.fixture(ns, 16)
    for offset in range(4097):
        peek(ns, 0, 0, 16, ptr=BASE + offset)
        peek(ns, 0, 1, 16, ptr=BASE + offset)
    for ident, ptr in itertools.product((0, 1, queue.LOW), (0, BASE - 1, BASE, MASK)):
        send.fresh(ns)
        peek(ns, ident, 0, 16, ptr=ptr)
        queue.update(ns.ctx, 0, 512, 16, 1)
        peek(ns, ident, 0, 16, ptr=ptr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = queue.fixture(path)
    with queue.private_queue(ns) as (ident, linux):
        for size in range(17):
            peek(ns, ident, 0, size, linux=linux)
            send.send(ns, ident, 7, size, linux=linux)
            for ordinal in (-1, 1, 0, 0):
                peek(ns, ident, ordinal, size, linux=linux)
            peek(ns, ident, 0, size, ptr=0, linux=linux)
            if size:
                peek(ns, ident, 0, size - 1, linux=linux)
                peek(ns, ident, 0, size - 1, flags=COPY | receive.NOERROR, linux=linux)
            queue.verify(ns, queue.CTL, ident, queue.STAT, linux=linux)
            receive.receive(ns, ident, 7, 16, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    ptr = send.place(code, page, 3, 77)
    for at in (101, 201, 301):
        page[at:at + 24] = page[3:27]
    page[401:401 + queue.SIZE] = queue.record(0, 0o600, 16, 17, 1)
    page[601:601 + queue.SIZE] = queue.record(0, 0o600, 16, 0, 1, 1)
    empty = (receive.RECEIVE, (0, BASE + 101, 16, 0, COPY), -42)
    calls = [
        (queue.GET, (0, 0o600), 0), empty, (send.SEND, (0, ptr, 16, send.NOWAIT), 0),
        (receive.RECEIVE, (0, BASE + 101, 16, 1, COPY), -42),
        (receive.RECEIVE, (0, BASE + 101, 15, 0, COPY), -7),
        (receive.RECEIVE, (0, BASE + 101, 15, 0, COPY | receive.NOERROR), -22),
        (receive.RECEIVE, (0, 0, 16, 0, COPY), -14),
        (receive.RECEIVE | TAG, (TAG, BASE + 101, 16, 0, TAG | COPY), 16),
        (receive.RECEIVE, (0, BASE + 201, 16, 0, COPY), 16),
        (queue.CTL, (0, queue.STAT, BASE + 401), 0),
        (receive.RECEIVE, (0, BASE + 301, 16, 77, send.NOWAIT), 16), empty,
        (queue.CTL, (0, queue.STAT, BASE + 601), 0), (queue.CTL, (0, queue.REMOVE, 0), 0),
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
    (output / "msg_copy-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

