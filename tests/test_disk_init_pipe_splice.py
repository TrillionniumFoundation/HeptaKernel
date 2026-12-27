#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare pipe-to-pipe splice and tee against Linux."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_memfd as memfd
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_counter as event
import test_disk_init_event_pwait as epwait
import test_disk_init_pipe_pair as pair
import test_disk_init_pipe_vectors as parent
from test_disk_init_credential_guest import check
from build_disk_init_pipe_splice import build, require

BASE, MASK, TAG = create.BASE, create.MASK, create.TAG
SPLICE, TEE = 275, 276
NONBLOCK = event.NONBLOCK
MARKER, PAGE = 0x50000000, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, TEE, SPLICE}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def install(ns, fast):
    flags = NONBLOCK if fast else 0
    pair.allocate(ns, flags=flags)
    create.lifetime.entry(ns.ctx, 1, None)
    page = bytearray(frames.PAGE)
    expected, ctx = page.copy(), bytearray(ns.ctx)
    struct.pack_into("<ii", expected, 9, 2, 3)
    for fd in (2, 3):
        mode = fd - 1
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + fd * 32, 1, fd + 1, mode, 0)
        struct.pack_into("<2Q", ctx, graph + 256 + fd * 16, 1, 0)
        struct.pack_into("<6Q", ctx, graph + 384 + fd * 48, 1, 2, 0, mode, 0, 1)
        struct.pack_into("<Q", ctx, event.STATUS + fd * 8, flags)
    start = event.data_at(2) - 16
    generation, = struct.unpack_from("<Q", ctx, start)
    struct.pack_into("<2Q4096x", ctx, start, generation + 1, 0)
    struct.pack_into("<Q", ctx, create.modes.MODES + 8, 0o10600)
    struct.pack_into("<Q", ctx, memfd.STATE + 8, MARKER)
    ctx[119648:119680] = bytes(32)
    ctx[120400:121104] = bytes(704)
    struct.pack_into("<Q", ctx, 122136, 0)
    ctx[122745] = 0
    sem.frame_check(ns, pair.PIPE2, (BASE + 9, flags, MASK, MASK), page, expected, ctx, 0)


def contents(seed, length):
    return bytes((seed + 17 * i) & 255 for i in range(length))


def seed_queue(ctx, slot, head, data):
    require(0 <= head < PAGE and len(data) <= PAGE, "fixture ring bounds")
    at = event.data_at(slot + 1)
    for i, byte in enumerate(data):
        ctx[at + (head + i) % PAGE] = byte
    struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, MARKER + head * 8192 + len(data))


def arguments(nr, src, dst, size, flags, offsets):
    if nr == TEE:
        return src, dst, size, flags
    return src, offsets[0], dst, offsets[1], size, flags


def linux_check(libc, nr, src, dst, size, flags, offsets, initial, target, result, after):
    fds = os.pipe2(NONBLOCK) + os.pipe2(NONBLOCK)
    try:
        for writer, data in ((fds[1], initial), (fds[3], target)):
            if data:
                require(os.write(writer, data) == len(data), "Linux seed write")
        source = fds[src] if src < 4 else -1
        sink = fds[dst] if dst < 4 else -1
        native = arguments(nr, source, sink, size, TAG | flags, offsets)
        got = sem.syscall(libc, nr, *native)
        require(got == result, f"Linux splice {nr} {native} got {got} expected {result}")
        for reader, want in zip((fds[0], fds[2]), after, strict=True):
            try:
                data = os.read(reader, PAGE)
            except BlockingIOError:
                data = b""
            require(data == want, "Linux FIFO data differs")
    finally:
        for fd in fds:
            os.close(fd)


def run(ns, nr, length, *, flags=0, src=0, dst=3, offsets=(0, 0),
        left=13, right=5, fast=True, linux=None):
    install(ns, fast)
    initial, target = contents(2, left), contents(93, right)
    seed_queue(ns.ctx, 0, PAGE - 3, initial)
    seed_queue(ns.ctx, 1, PAGE - 7, target)
    ctx = bytearray(ns.ctx)
    after = (initial, target)
    if nr == SPLICE and not length:
        result = 0
    elif flags & ~15:
        result = -22
    elif not length:
        result = 0
    elif max(src, dst) >= 4:
        result = -9
    elif nr == SPLICE and any(offsets):
        result = -29
    elif src % 2 or not dst % 2:
        result = -9
    elif src // 2 == dst // 2:
        result = -22
    else:
        source, sink = src // 2, dst // 2
        start, count = pair.state(ctx, source)
        end, occupied = pair.state(ctx, sink)
        amount = min(count, PAGE - occupied, length)
        if not amount:
            result = -11 if fast or flags & 2 else -95
        else:
            result = amount
            expected = list(after)
            expected[sink] += expected[source][:amount]
            seed_queue(ctx, sink, end, expected[sink])
            if nr == SPLICE:
                expected[source] = expected[source][amount:]
                seed_queue(ctx, source, (start + amount) % PAGE, expected[source])
            after = tuple(expected)
    args = arguments(nr, TAG | src, TAG | dst, length, TAG | flags, offsets)
    if linux:
        linux_check(linux, nr, src, dst, length, flags, offsets, initial, target, result, after)
    page = bytearray(frames.PAGE)
    if nr == TEE:
        args += (MASK, MASK)
    epwait.frame_check(ns, nr, args, page, page, ctx, result)


def common(ns, linux=None):
    for nr in (SPLICE, TEE):
        for src, dst in itertools.product((0, 1, 2, 3, 7), repeat=2):
            run(ns, nr, 4, src=src, dst=dst, linux=linux)
        for flags, length in itertools.product((0, 1, 2, 4, 8, 15, 16, 63), (0, 1, 9, 129)):
            run(ns, nr, length, flags=flags, linux=linux)
        run(ns, nr, 1, left=0, linux=linux)
        run(ns, nr, 0, src=7, dst=7, linux=linux)
        for length in (3, 7, 17, 157, 4096):
            run(ns, nr, length, left=length, right=0, linux=linux)
    for offsets in ((1, 0), (0, 1), (1, 1)):
        run(ns, SPLICE, 4, offsets=offsets, linux=linux)


def host_checks(path):
    ns = create.sx.namespace(path)
    common(ns)
    for nr in (SPLICE, TEE):
        for flags, fast in itertools.product((0, 2), (True, False)):
            for count, space in itertools.product((0, 7, 47), (0, 1, 3, 19)):
                run(ns, nr, 29, flags=flags, fast=fast, left=count, right=PAGE-space)
    return {"frames": ns.calls}


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    common(ns, linux=libc)
    print(json.dumps(ns.calls // 3))


def workload():
    code, page = pair.ep.setup()
    struct.pack_into("<iiii", page, 101, 0, 1, 2, 3)
    page[131:138], page[141:143] = b"alalpha", b"ha"
    page[151:155] = b"beta"
    calls = [
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (pair.PIPE2, (BASE + 101, NONBLOCK), 0), (pair.PIPE2, (BASE + 109, NONBLOCK), 0),
        (TEE, (0, 3, 3, 0), -11), (pair.WRITE, (1, BASE, 5), 5),
        (TEE | TAG, (TAG, TAG | 3, 2, TAG), 2),
        (SPLICE, (0, 1, 3, 0, 3, 2), -29), (SPLICE, (0, 0, 3, 0, 3, 0), 3),
        (TEE, (0, 3, 19, 2), 2), (pair.READ, (2, BASE + 131, 27), 7),
        (pair.READ, (0, BASE + 141, 8), 2), (pair.WRITE, (3, BASE + 8, 4), 4),
        (SPLICE | TAG, (TAG | 2, 0, TAG | 1, 0, 9, TAG | 15), 4),
        (pair.READ, (0, BASE + 151, 8), 4), (TEE, (0, 1, 9, 0), -22),
        (SPLICE, (2, 0, 1, 0, 2, 16), -22), (3, (1,), 0),
        (TEE, (0, 3, 5, 0), 0), (SPLICE, (0, 0, 3, 0, 5, 0), 0),
        (436, (0, 3, 0), 0),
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
    (output / "pipe_splice-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

