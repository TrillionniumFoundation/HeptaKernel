#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check eventfd readv scatter and writev segment accounting against Linux."""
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
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_counter as event
from test_disk_init_credential_guest import check
from build_disk_init_event_vectors import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
READV, WRITEV = 19, 20
DIRECT, LOCAL = event.DIRECT, event.LOCAL
OPTIONS, COMMANDS = event.OPTIONS, event.COMMANDS
METADATA, CONTROLS = event.METADATA, event.CONTROLS
abi_checks, selector_checks = event.abi_checks, event.selector_checks


def mapped(ptr, size):
    return BASE <= ptr and ptr + size <= BASE + 4096


def apply(nr, vectors, ptr, page, ctx):
    count = len(vectors)
    if count > 1024:
        return -22
    if not count:
        return 0
    if not mapped(ptr, count * 16):
        return -14
    for addr, size in vectors:
        if size >= 1 << 63:
            return -22
        if addr >= 1 << 47 or addr + size > 1 << 47:
            return -14
    total = sum(size for addr, size in vectors)
    if not total:
        return 0
    counter, = struct.unpack_from("<Q", ctx, event.data_at(1))
    flags, = struct.unpack_from("<Q", ctx, event.STATUS)
    tag, = struct.unpack_from("<Q", ctx, event.memfd.STATE)
    wait = -11 if flags & event.NONBLOCK else -95
    done = 0
    if nr == READV:
        if total < 8:
            return -22
        if not counter:
            return wait
        value = 1 if tag & event.SEMAPHORE else counter
        struct.pack_into("<Q", ctx, event.data_at(1), counter - value)
        raw = struct.pack("<Q", value)
        for addr, size in vectors:
            for i in range(min(size, 8 - done)):
                if not mapped(addr + i, 1):
                    return -14
                page[addr + i - BASE] = raw[done]
                done += 1
        return done
    for addr, size in vectors:
        if not size and done:
            continue
        if size != 8:
            return done or -22
        if not mapped(addr, 8):
            return done or -14
        value, = struct.unpack_from("<Q", page, addr - BASE)
        if value == MASK:
            return done or -22
        if value + counter >= MASK:
            return done or wait
        counter += value
        done += 8
        struct.pack_into("<Q", ctx, event.data_at(1), counter)
    return done


def verify(ns, nr, vectors, *, ptr=BASE + 3, linux=None):
    page = bytearray(frames.PAGE)
    for off, value in ((301, 7), (401, 11), (501, MASK), (601, MASK - 1)):
        struct.pack_into("<Q", page, off, value)
    count = len(vectors)
    if mapped(ptr, count * 16):
        for i, item in enumerate(vectors):
            struct.pack_into("<QQ", page, ptr - BASE + i * 16, *item)
    ctx, expected = bytearray(ns.ctx), page.copy()
    rc = apply(nr, vectors, ptr, expected, ctx)
    if linux:
        libc, fd = linux
        require(rc != -95 and mapped(ptr, count * 16), "Linux event vector scope")
        data = C.create_string_buffer(bytes(page), len(page))
        vec = (C.c_uint64 * (2 * count))()
        for i, (addr, size) in enumerate(vectors):
            require(mapped(addr, size), "Linux vector span")
            vec[2 * i], vec[2 * i + 1] = C.addressof(data) + addr - BASE, size
        got = sem.syscall(libc, nr, fd, C.addressof(vec), count)
        require(got == rc and data.raw == expected,
                f"Linux eventfd vector {nr} {vectors} got {got} expected {rc}")
    sem.frame_check(ns, nr, (TAG, ptr, count, MASK), page, expected, ctx, rc)


def cases():
    for sizes in ((), (0,), (0, 8), (3, 5), (1, 3, 4), (8, 8), (8, 7), (7, 8),
                  (9, 8), (8, 0, 8), (1,), (8,) * 9, (8,) * 16):
        yield tuple((BASE + (301 if i % 2 == 0 else 401), size) for i, size in enumerate(sizes))
    yield ((BASE + 301, 8), (BASE + 501, 8))
    yield ((BASE + 601, 8), (BASE + 401, 8))
    yield ((BASE + 19, 3), (BASE + 401, 5))
    yield ((BASE + 4088, 4), (BASE + 4088, 4))


def host_checks(path):
    ns = create.sx.namespace(path)
    event.allocate(ns, event.EVENT2, 7, event.NONBLOCK)
    for offset in range(4097):
        struct.pack_into("<Q", ns.ctx, event.data_at(1), 0x0102030405060708)
        verify(ns, READV, ((BASE + 303, 3), (BASE + 311, 5)), ptr=BASE + offset)
        verify(ns, WRITEV, ((BASE + 301, 8),), ptr=BASE + offset)
    for flags, nr in itertools.product((0, 1, event.NONBLOCK, event.FLAGS), (READV, WRITEV)):
        event.allocate(ns, event.EVENT2, 0, flags)
        for value in (0, 1, MASK - 1):
            for vec in (*cases(), ((0, 8),), ((MASK, 8),), ((BASE, MASK),),
                        ((BASE + 4092, 8),), ((BASE + 301, 8), (0, 8)),
                        ((BASE, 1),) * 256, ((BASE, 1),) * 1025):
                struct.pack_into("<Q", ns.ctx, event.data_at(1), value)
                verify(ns, nr, vec)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for flags, nr, vec in itertools.product((event.NONBLOCK, event.FLAGS), (READV, WRITEV), cases()):
        fd = event.allocate(ns, event.EVENT2, 0x01020304, flags, linux=libc)
        try:
            verify(ns, nr, vec, linux=(libc, fd))
            event.io(ns, event.READ, linux=(libc, fd))
        finally:
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()

    def word(at, value):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)

    word(0, int.from_bytes(b"alpha", "little"))
    word(103, 7)
    word(119, 11)
    for at, vectors in ((303, ((103, 8), (119, 8))), (403, ((501, 3), (521, 5))),
                        (603, ((619, 3), (703, 5))), (803, ((103, 8), (119, 7))),
                        (903, ((103, 4), (119, 3)))):
        for i, (target, size) in enumerate(vectors):
            word(at + i * 16, BASE + target)
            word(at + i * 16 + 8, size)
    for at, value in ((501, 21), (619, 7)):
        page[at:at + 3] = value.to_bytes(3, "little")
    page[521:526] = page[703:708] = bytes(5)
    calls = [
        (87, (BASE,), 0), (event.EVENT2, (3, event.NONBLOCK), 0),
        (WRITEV, (0, BASE + 303, 0), 0), (READV, (0, 0, 0), 0),
        (READV, (0, BASE + 903, 2), -22), (WRITEV, (0, BASE + 903, 2), -22),
        (WRITEV | TAG, (TAG, BASE + 303, 2), 16),
        (READV, (0, BASE + 403, 2), 8), (READV, (0, BASE + 403, 2), -11),
        (WRITEV, (0, BASE + 803, 2), 8), (READV, (0, BASE + 603, 2), 8),
        (WRITEV, (0, BASE + 4065, 2), -14), (READV, (0, 0, 1025), -22),
        (3, (0,), 0),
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
    (output / "event_vectors-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

