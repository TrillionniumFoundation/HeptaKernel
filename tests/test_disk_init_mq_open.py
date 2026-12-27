#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare POSIX message queue creation, reopening and unlinking with Linux."""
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
import test_disk_init_event_pwait as epwait
import test_disk_init_socket_connect as parent
from test_disk_init_credential_guest import check
from build_disk_init_mq_open import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
OPEN, UNLINK = 240, 241
NONBLOCK, CLOEXEC, CREATE, EXCL = event.NONBLOCK, event.CLOEXEC, 64, 128
NAMED, UNLINKED = 0x57000000, 0x57000001
RDWR, MODE, PAGE = 2, 0o600, 4096
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = {*parent.METADATA, OPEN, UNLINK}, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def prepare(ns, free):
    memfd.prepare(ns, free=free)
    ns.ctx[event.STATUS:event.STATUS + 64] = bytes(64)


def publish(ctx, slot, fd, name, flags, attr):
    graph = create.GRAPH
    inode = slot + 1
    mode = (flags & 3) + 1
    struct.pack_into("<4Q", ctx, graph + 32 * fd, 1, fd + 1, mode, 0)
    struct.pack_into("<2Q", ctx, graph + 256 + 16 * fd, 1, 1)
    struct.pack_into("<6Q", ctx, graph + 384 + 48 * fd, 1, inode, 0, mode, 0, 1)
    struct.pack_into("<Q", ctx, event.STATUS + 8 * fd, flags & NONBLOCK)
    if attr is not None:
        start = event.data_at(inode)
        generation, = struct.unpack_from("<Q", ctx, start - 16)
        struct.pack_into("<2Q4096x", ctx, start - 16, generation + 1, 0)
        struct.pack_into("<4Q", ctx, start, *attr, 0, len(name))
        ctx[start + 40:start + 40 + len(name)] = name
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * slot, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, NAMED)
        ctx[119616 + 32 * slot:119648 + 32 * slot] = bytes(32)
        ctx[119696 + 704 * slot:120400 + 704 * slot] = bytes(704)
        struct.pack_into("<Q", ctx, 122128 + slot * 8, 0)
        ctx[122744 + slot] = 0
    ctx[event.data_at(inode) + 296 + fd] = int(bool(flags & CLOEXEC))


def flags_at(ns, fd, flags, target=None, *, access=RDWR):
    page = bytearray(frames.PAGE)
    for command, expected in ((1, 1), (3, access | (flags & (NONBLOCK | CLOEXEC)))):
        if target:
            libc, descriptor = target
            got = sem.syscall(libc, 72, descriptor, command)
            require(got == expected, f"Linux fcntl {command} got {got}")
        args = TAG | fd, TAG | command, 0, 0
        ctx = bytearray(ns.ctx)
        if command == 1:
            frame = frames.registers(TAG | 72, args[:3])
            frame[5] = 0
            saved = [frame[i] for i in create.dirs.task.REGISTERS]
            saved[0] = 72
            struct.pack_into("<16Q", ctx, 65696, *saved)
            ctx[65824:65920] = ctx[65600:65696]
            ctx[65920:70016] = page
            struct.pack_into("<Q", ctx, 70016, expected)
        sem.frame_check(ns, 72, args, page, page, ctx, expected)


def open_queue(ns, name, flags, rc, *, attr=None, slot=0, mode=MODE, libc=None,
               ptr=BASE + 11, attrp=BASE + 333):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    if epwait.mapped(ptr, len(name) + 1):
        page[ptr - BASE:ptr - BASE + len(name) + 1] = name + b"\0"
    if attr is None:
        attrp = 0
    elif epwait.mapped(attrp, 64):
        struct.pack_into("<8Q", page, attrp - BASE, MASK, *attr, 33, 44, 55, 66, 77)
    if rc >= 0:
        publish(ctx, slot, rc, name, flags, attr)
    target = None
    if libc:
        buf = C.create_string_buffer(bytes(page), len(page))
        raw = C.addressof(buf)
        data = raw + ptr - BASE if ptr >= BASE else ptr
        at = raw + attrp - BASE if attrp >= BASE else attrp
        got = sem.syscall(libc, OPEN, data, TAG | flags, TAG | mode, at)
        if rc >= 0:
            require(got >= 0, f"Linux mq_open {flags} got {got}")
            target = libc, got
        else:
            require(got == rc, f"Linux mq_open {flags} got {got} wanted {rc}")
        require(buf.raw == page, "Linux changed input")
    args = ptr, TAG | flags, TAG | mode, attrp
    sem.frame_check(ns, OPEN, args, page, page.copy(), ctx, rc)
    return target


def unlink(ns, name, rc=0, *, slot=0, libc=None):
    page, ctx = bytearray(frames.PAGE), bytearray(ns.ctx)
    page[7:8 + len(name)] = name + b"\0"
    if not rc:
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * slot, UNLINKED)
    if libc:
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, UNLINK, C.addressof(buf) + 7)
        require(got == rc and buf.raw == page, f"Linux mq_unlink got {got} wanted {rc}")
    sem.frame_check(ns, UNLINK, (BASE + 7, MASK, MASK, MASK), page, page.copy(), ctx, rc)


def readiness(ns, fd, mask, target=None):
    page = bytearray(frames.PAGE)
    struct.pack_into("<iHH", page, 7, fd, 325, 0xffff)
    expected = page.copy()
    struct.pack_into("<H", expected, 13, mask)
    if target:
        libc, descriptor = target
        output = C.create_string_buffer(struct.pack("<iHH", descriptor, 325, 0xffff), 8)
        got = sem.syscall(libc, 7, C.addressof(output), 1, 0)
        require(got == int(bool(mask)) and output.raw[6:] == expected[13:15], "Linux queue poll")
    sem.frame_check(ns, 7, (BASE + 7, 1, 0, MASK), page, expected, bytearray(ns.ctx), int(bool(mask)))


def unique_name():
    return b"heptakernel-mq-" + str(os.getpid()).encode() + b"-" + os.urandom(8).hex().encode()


def cleanup(libc, name, descriptors):
    if libc:
        for _, fd in descriptors:
            os.close(fd)
        if descriptors:
            buf = C.create_string_buffer(name)
            require(sem.syscall(libc, UNLINK, C.addressof(buf)) in (0, -2), "Linux mq cleanup")


def exercise(ns, libc=None):
    for slot, flags, attr in itertools.product((0, 1), (0, CLOEXEC, NONBLOCK, NONBLOCK | CLOEXEC),
                                                ((1, 1), (4, 128), (10, 320))):
        prepare(ns, (slot,))
        name = unique_name()
        if attr[0] == 10:
            name = name.ljust(255, b"x")
        handles = []
        try:
            open_queue(ns, name, RDWR, -2, libc=libc)
            new = flags | RDWR | CREATE | EXCL
            first = open_queue(ns, name, new, 0, attr=attr, slot=slot, libc=libc)
            handles.append(first)
            flags_at(ns, 0, flags, first)
            readiness(ns, 0, 260, first)
            open_queue(ns, name, new, -17, attr=attr, libc=libc)
            open_queue(ns, name, new, -14, attr=attr, libc=libc, attrp=1)
            second = open_queue(ns, name, RDWR | CREATE, 1, slot=slot, libc=libc)
            handles.append(second)
            flags_at(ns, 1, 0, second)
            unlink(ns, name[:-1], -2, libc=libc)
            unlink(ns, name, slot=slot, libc=libc)
            unlink(ns, name, -2, libc=libc)
            open_queue(ns, name, RDWR, -2, libc=libc)
            readiness(ns, 0, 260, first)
            readiness(ns, 1, 260, second)
        finally:
            cleanup(libc, name, handles)
    prepare(ns, (0, 1))
    name = unique_name()
    flags = RDWR | CREATE | EXCL
    for invalid, rc in ((b"", -2), (name + b"/x", -13), (name.ljust(256, b"x"), -36)):
        open_queue(ns, invalid, RDWR, rc, libc=libc)
        unlink(ns, invalid, rc, libc=libc)
    open_queue(ns, name, RDWR, -14, ptr=0, libc=libc)
    for attr in ((0, 1), (1, 0), (MASK, 1), (1, MASK)):
        open_queue(ns, name, flags, -22, attr=attr, libc=libc)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    name, attr = b"local", (2, 64)
    flags = RDWR | CREATE
    prepare(ns, ())
    open_queue(ns, name, flags, -28, attr=attr)
    prepare(ns, (0, 1))
    open_queue(ns, name, flags, -14, ptr=BASE + PAGE - len(name))
    open_queue(ns, name, flags, -14, attr=attr, attrp=BASE + PAGE - 63)
    open_queue(ns, name, flags, -95)
    open_queue(ns, name, flags, -95, mode=0o644, attr=attr)
    open_queue(ns, name, flags, -95, attr=(1, 321))
    open_queue(ns, name, flags, -22, attr=(11, 1))
    open_queue(ns, name, flags, -22, attr=(1, 8193))
    open_queue(ns, name, flags, 0, attr=attr, attrp=BASE + PAGE - 64)
    unlink(ns, name)
    open_queue(ns, name, flags, 1, attr=(3, 9), slot=1, ptr=BASE + PAGE - len(name) - 1)
    for fd in range(2, 8):
        open_queue(ns, name, RDWR, fd, slot=1)
    open_queue(ns, name, RDWR, -24)
    unlink(ns, name, slot=1)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    exercise(ns, libc)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    code.extend([f"movq $3, {BASE + 119:#x}", f"movq $128, {BASE + 127:#x}",
                 "movabs $0x14500000000, %rax", f"movq %rax, {BASE + 209:#x}"])
    struct.pack_into("<QQ", page, 119, 3, 128)
    struct.pack_into("<iHH", page, 209, 0, 325, 260)
    create_flags = CREATE | RDWR | EXCL | NONBLOCK
    calls = [
        (OPEN, (BASE, RDWR, 0, 0), -2), (87, (BASE,), 0),
        (OPEN | TAG, (BASE, TAG | create_flags, TAG | MODE, BASE + 111), 0),
        (72, (0, 1, 0), 1), (72, (0, 3, 0), NONBLOCK | RDWR),
        (7, (BASE + 209, 1, 0), 1), (3, (0,), 0),
        (OPEN, (BASE, create_flags, MODE, BASE + 111), -17),
        (OPEN, (BASE + 8, create_flags, MODE, BASE + 111), -28),
        (OPEN, (BASE, RDWR, 0, 0), 0), (72, (0, 3, 0), RDWR),
        (OPEN, (BASE, RDWR, 0, 0), 1), (UNLINK, (BASE,), 0),
        (UNLINK, (BASE,), -2), (OPEN, (BASE, RDWR, 0, 0), -2),
        (OPEN, (BASE, create_flags, MODE, BASE + 111), -28),
        (436, (0, 1, 0), 0), (OPEN, (BASE, create_flags, MODE, BASE + 111), 0),
        (3, (0,), 0), (UNLINK, (BASE,), 0),
        (OPEN, (BASE + 8, create_flags, MODE, BASE + 111), 0),
        (UNLINK, (BASE + 8,), 0), (3, (0,), 0),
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
    (output / "mq_open-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

