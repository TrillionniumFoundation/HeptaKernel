#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare directory records, cookies and short reads against Linux."""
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
import test_disk_init_memfd as memfd
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_counter as event
import test_disk_init_event_poll as ep
import test_disk_init_event_pwait as epwait
import test_disk_init_root_open as parent
import test_disk_init_directory_rename as rename
import test_disk_init_pidfd_open as pidfds
import test_disk_init_accounting_ops as tasks
from test_disk_init_credential_guest import check
from build_disk_init_getdents import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OLD, MODERN = 78, 217
ROOT_ID, DIRECTORY = parent.ROOT_ID, parent.DIRECTORY
DIRECT, LOCAL = {*parent.DIRECT, OLD, MODERN}, parent.LOCAL
ROOT_ROWS = {b"x": (0, 0o755), b"middle entry": (4, 0o700), b"y" * 31: (7, 0o711)}
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=METADATA):
    report = tasks.process.route.selector_checks(library, extra=DIRECT | extra, prctl=OPTIONS | CONTROLS)
    for name, direct, options in (("process", DIRECT, OPTIONS), ("accounting", LOCAL, COMMANDS)):
        selector = getattr(C.CDLL(str(library)), name + "_route")
        selector.argtypes = [C.c_uint64, C.c_uint64]
        selector.restype = C.c_uint8
        for nr, cmd in itertools.product((*range(512), LOW), (*range(128), LOW)):
            expected = nr in direct or (nr == 157 and cmd in options)
            require(selector(nr, cmd) == int(expected), f"{name} route {nr} {cmd}")
        report[name + "_cases"] = 513 * 129
    return report


def encode(nr, ino, cookie, kind, name):
    length = (27 + len(name)) & ~7
    data = bytearray([0xa5] * length)
    struct.pack_into("<QQH", data, 0, ino, cookie, length)
    at = 19 if nr == MODERN else 18
    data[18 if nr == MODERN else -1] = kind
    data[at:at + len(name) + 1] = name + b"\0"
    return data


def listing(slot, rows):
    other = 1 - slot
    initial = [(ROOT_ID, 1, 4, b"."), (ROOT_ID, 2, 4, b".."),
               (other + 1, 3 + other, 8, (b"alpha", b"beta")[other])]
    dirs = sorted((index + 3, index + 5, 4, name) for name, (index, mode) in rows.items())
    return initial + dirs


def linux_check(target, nr, ptr, count, page, rc, entries):
    libc, fd = target
    buf = C.create_string_buffer(bytes(page), len(page))
    at = ptr - BASE
    address = C.addressof(buf) + at if ptr else 0
    got = sem.syscall(libc, nr, fd, address, TAG | count)
    require(got == rc, f"Linux getdents {nr} {count} got {got} expected {rc}")
    if rc <= 0:
        require(buf.raw == page, "Linux changed page on error or EOF")
        return
    require(buf.raw[:at] == page[:at] and buf.raw[at + rc:] == page[at + rc:],
            "Linux listing exceeded result")
    seen = []
    used = 0
    while used < rc:
        start = at + used
        ino, cookie, size = struct.unpack_from("<QQH", buf.raw, start)
        require(24 <= size <= 56 and size % 8 == 0 and used + size <= rc, "Linux record length")
        record = buf.raw[start:start + size]
        name = record[19 if nr == MODERN else 18:].split(b"\0", 1)[0]
        require(name in {r[3] for r in entries}, "Linux unexpected entry")
        kind = record[18 if nr == MODERN else -1]
        require(ino == os.lstat(name, dir_fd=fd).st_ino, "Linux inode identity")
        require(record == encode(nr, ino, cookie, kind, name), "Linux directory record")
        seen.append((kind, name))
        used += size
    require(sorted(seen) == sorted((r[2], r[3]) for r in entries), "Linux names or types")
    require(os.lseek(fd, 0, os.SEEK_CUR) == cookie, "Linux continuation position")


def verify(ns, nr, count, records, *, ptr=BASE + 9, fd=0, error=None, target=None):
    page = bytearray([0xa5] * 4096)
    expected, ctx = page.copy(), bytearray(ns.ctx)
    rc = error
    emitted = []
    if rc is None:
        obj, = struct.unpack_from("<Q", ctx, create.GRAPH + 32 * fd + 8)
        field = create.GRAPH + 400 + 48 * (obj - 1)
        cursor, = struct.unpack_from("<Q", ctx, field)
        rc = 0
        for item in records:
            if item[1] <= cursor:
                continue
            data = encode(nr, *item)
            if rc + len(data) > count or count > 0x7fffffff:
                rc = rc or -22
                break
            if not epwait.mapped(ptr + rc, len(data)):
                rc = rc or -14
                break
            start = ptr + rc - BASE
            expected[start:start + len(data)] = data
            emitted.append(item)
            rc += len(data)
            struct.pack_into("<Q", ctx, field, item[1])
    if target:
        linux_check(target, nr, ptr, count, page, rc, emitted)
    sem.frame_check(ns, nr, (TAG | fd, ptr, TAG | count, MASK), page, expected, ctx, rc)


def setup(ns, slot, rows, libc=None):
    parent.mq.prepare(ns, (slot,))
    rename.put_rows(ns.ctx, rows)
    return parent.open_root(ns, slot, parent.OPENAT, b".", DIRECTORY, 0, libc=libc)


def exercise(ns, libc=None):
    for slot, nr in itertools.product((0, 1), (OLD, MODERN)):
        for rows in ({}, ROOT_ROWS):
            items = listing(slot, rows)
            if libc:
                Path(os.fsdecode(items[2][3])).touch()
                for name in rows:
                    os.mkdir(name)
            target = setup(ns, slot, rows, libc)
            try:
                for count in (0, 1, 18, 22, 23, LOW):
                    verify(ns, nr, count, items, target=target)
                verify(ns, nr, 24, items, ptr=0, target=target)
                for _ in range(2):
                    verify(ns, nr, 24, items, target=target)
                verify(ns, nr, 512, items, target=target)
                verify(ns, nr, 512, items, target=target)
                parent.seek(ns, 0, 0, 0, 0, target)
                verify(ns, nr, 512, items, target=target)
                verify(ns, nr, 0, items, target=target)
            finally:
                if target:
                    os.close(target[1])
                if libc:
                    os.unlink(items[2][3])
                    for name in rows:
                        os.rmdir(name)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for nr, slot in itertools.product((OLD, MODERN), (0, 1)):
        setup(ns, slot, ROOT_ROWS)
        items = listing(slot, ROOT_ROWS)
        verify(ns, nr, 32, items, fd=7, error=-9)
        verify(ns, nr, 512, items, ptr=BASE + 4096 - 48)
        for cursor in (0, 1, 2, 3, 4, 5, 8, 11, 12, 1 << 30):
            for count in (0, 22, 24, 25, 31, 32, 48, 55, 56, 59, 64, 192, 256):
                parent.seek(ns, 0, cursor, 0, cursor)
                verify(ns, nr, count, items)
                verify(ns, nr, 512, items)
        parent.seek(ns, 0, 4, 0, 4)
        ns.ctx[rename.DIR + 16] = ord("/")
        verify(ns, nr, 512, items, error=-5)
        parent.mq.prepare(ns, (slot,))
        pidfds.allocate(ns, slot, 1, 0, 0)
        verify(ns, nr, 512, items, error=-20)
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
    code.extend(["movw $46, 0x600039", "movw $120, 0x60003b"])
    page[57:61] = b".\0x\0"
    items = listing(0, {b"x": (0, 0o755)})
    page[257:305] = b"".join(encode(OLD, *item) for item in items[:2])
    page[327:375] = b"".join(encode(MODERN, *item) for item in items[2:])
    page[410:506] = b"".join(encode(MODERN, *item) for item in items)
    calls = [
        (87, (BASE,), 0), (83, (BASE + 59, 0o755), 0),
        (parent.OPENAT, (parent.CWD, BASE + 57, DIRECTORY, 0), 0),
        (32, (0,), 1), (OLD, (0, BASE + 257, 23), -22),
        (OLD, (0, BASE + 257, 48), 48), (MODERN, (1, BASE + 327, 24), 24),
        (MODERN, (0, BASE + 351, 48), 24), (8, (1, 0, 1), 5),
        (MODERN, (1, BASE + 351, 48), 0), (3, (0,), 0),
        (8, (1, 0, 0), 0), (MODERN | TAG, (TAG | 1, BASE + 410, TAG | 128), 96),
        (3, (1,), 0), (OLD, (1, BASE + 410, 32), -9),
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
    (output / "getdents-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

