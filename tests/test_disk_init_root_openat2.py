#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare root openat2 lookups and retained flags with Linux."""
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
import test_disk_init_event_poll as ep
import test_disk_init_fanotify_links as parent
import test_disk_init_path_directory as refs
import test_disk_init_root_readonly as plain
import test_disk_init_root_open as root
import test_disk_init_symlink as sy
from test_disk_init_credential_guest import check
from build_disk_init_root_openat2 import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OPENAT2, PATH, NOFOLLOW = 437, os.O_PATH, os.O_NOFOLLOW
DIRECTORY, LARGEFILE, CWD = os.O_DIRECTORY, 32768, create.CWD
CLOEXEC, NONBLOCK = event.CLOEXEC, event.NONBLOCK
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


def open_how(ns, slot, name, flags, rc, *, resolve=0, mode=0, size=24, libc=None,
             fd=CWD, actual=None, where=95, extension=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    ptr = BASE + 3
    page[3:4 + len(name)] = name + b"\0"
    payload = bytearray(struct.pack("<QQQ", flags, mode, resolve))
    if size > len(payload):
        payload.extend(bytes(size - len(payload)))
    if extension is not None:
        payload[extension] = 1
    fits = 0 <= where <= 4096 - len(payload)
    if fits:
        page[where:where + len(payload)] = payload
    args = TAG | fd, ptr, BASE + where, size
    if rc >= 0:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32 * rc, 1, rc + 1, 1, 0)
        struct.pack_into("<2Q", ctx, graph + 256 + 16 * rc, 1, int(bool(flags & CLOEXEC)))
        struct.pack_into("<6Q", ctx, graph + 384 + 48 * rc, 1, slot + 1, 0, 1, 0, 1)
        start = event.data_at(slot + 1) - 16
        generation, = struct.unpack_from("<Q", ctx, start)
        struct.pack_into("<2Q4096x", ctx, start, generation + 1, 0)
        if flags & PATH:
            struct.pack_into("<Q", ctx, start + 16, flags & (PATH | NOFOLLOW | DIRECTORY))
        elif not flags & DIRECTORY:
            struct.pack_into("<Q", ctx, start + 16, LARGEFILE)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, root.ROOT_TAG)
        struct.pack_into("<Q", ctx, event.STATUS + 8 * rc, flags & NONBLOCK)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    sem.frame_check(ns, OPENAT2, args, page, page, ctx, rc)
    if libc:
        require(fits, "native open_how span")
        directory = actual if actual is not None else fd
        text = C.create_string_buffer(name)
        raw = C.create_string_buffer(bytes(payload), len(payload))
        got = sem.syscall(libc, OPENAT2, TAG | directory, C.addressof(text), C.addressof(raw), size)
        require(got >= 0 if rc >= 0 else got == rc,
                f"Linux openat2 {name!r} flags {flags:#x} scope {resolve} got {got} expected {rc}")
        if got >= 0:
            current, expected = os.fstat(got), os.stat("/")
            require((current.st_dev, current.st_ino) == (expected.st_dev, expected.st_ino),
                    "Linux opened a different directory")
            return libc, got
    return None


def exercise(ns, libc=None):
    names = (b".", b"/", b"..", b"./", b".//..", b"/../.", b".././..")
    options = (0, DIRECTORY, NONBLOCK | CLOEXEC, DIRECTORY | NONBLOCK | CLOEXEC,
               PATH, PATH | DIRECTORY, PATH | CLOEXEC, PATH | DIRECTORY | NOFOLLOW | CLOEXEC)
    for slot, name, flags, resolve in itertools.product((0, 1), names, options, (0, 1, 2, 4, 7)):
        sy.setup(ns, (slot,))
        size = 24 + resolve
        target = open_how(ns, slot, name, flags, 0, resolve=resolve, size=size,
                          where=4096 - size, fd=LOW if name.startswith(b"/") else CWD, libc=libc)
        try:
            verify = refs.flags_at if flags & PATH else plain.flags_at
            verify(ns, 0, flags, target)
            root.inspect(ns, 0, BASE + 73)
        finally:
            if target:
                os.close(target[1])
    sy.setup(ns, (0, 1))
    first = open_how(ns, 0, b".", PATH, 0, libc=libc)
    second = None
    try:
        second = open_how(ns, 1, b"./..", DIRECTORY, 1, libc=libc, fd=0,
                          actual=first[1] if first else None)
        refs.flags_at(ns, 0, PATH, first)
        plain.flags_at(ns, 1, DIRECTORY, second)
    finally:
        for item in (second, first):
            if item:
                os.close(item[1])
    sy.setup(ns, (0,))
    for invalid in (dict(mode=1), dict(resolve=64), dict(resolve=24), dict(size=23)):
        open_how(ns, 0, b".", 0, -22, libc=libc, **invalid)
    for flags in (PATH | NONBLOCK, PATH | 1, 1 << 32, DIRECTORY | os.O_CREAT):
        open_how(ns, 0, b".", flags, -22, libc=libc)
    for i in range(24, 64):
        open_how(ns, 0, b".", 0, -7, size=64, extension=i, libc=libc)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    sy.setup(ns, ())
    open_how(ns, 0, b".", 0, -28)
    sy.setup(ns, (0,))
    for pos in range(4073, 4097):
        open_how(ns, 0, b".", PATH, -14, where=pos)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    previous = os.getcwd()
    os.chdir("/")
    try:
        exercise(ns, libc)
    finally:
        os.chdir(previous)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()

    def words(at, *values):
        for value in values:
            code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
            struct.pack_into("<Q", page, at, value)
            at += 8

    words(95, int.from_bytes(b".", "little"))
    words(105, int.from_bytes(b"/../.", "little"))
    words(115, int.from_bytes(b"./..", "little"))
    words(131, PATH | DIRECTORY | NOFOLLOW | CLOEXEC, 0, 7, 0)
    words(171, NONBLOCK, 0, 0)
    words(201, DIRECTORY, 0, 0, 1)
    words(241, PATH | NONBLOCK, 0, 0)
    page[311:455] = root.record()
    page[471:615] = root.record()
    dot, absolute, parent_name = BASE + 95, BASE + 105, BASE + 115
    path, plain = BASE + 131, BASE + 171
    calls = [
        (OPENAT2, (CWD, dot, path, 23), -22),
        (OPENAT2, (CWD, dot, BASE + 201, 32), -7),
        (OPENAT2, (CWD, dot, BASE + 241, 24), -22),
        (OPENAT2, (CWD, dot, plain, 24), -28),
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (OPENAT2 | TAG, (LOW, absolute, path, 32), 0),
        (72, (0, 1), 1), (72, (0, 3), PATH | DIRECTORY | NOFOLLOW),
        (5, (0, BASE + 311), 0), (0, (0, BASE, 4), -9),
        (OPENAT2, (0, parent_name, plain, 24), 1),
        (72, (1, 1), 0), (72, (1, 3), LARGEFILE | NONBLOCK),
        (5, (1, BASE + 471), 0), (0, (1, BASE, 4), -21),
        (3, (0,), 0), (3, (1,), 0),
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
    (output / "root_openat2-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

