#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check epoll creation, single-counter interest and level-triggered readiness."""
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
import test_disk_init_event_vectors as parent
from test_disk_init_credential_guest import check
from build_disk_init_event_poll import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
CREATE, CREATE1, CTL, WAIT = 213, 291, 233, 232
ADD, DELETE, MODIFY = 1, 2, 3
IN, OUT, LOW = 1, 4, 0xffffffff
POLL_DATA = event.data_at(2)
COUNTER = event.data_at(1)
COOKIE = 0x8877665544332211
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA = {*parent.METADATA, CREATE, CREATE1, CTL, WAIT}
CONTROLS = parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library):
    return event.parent.selector_checks(library, extra=METADATA)


def prepare(ns, value=0, *, linux=None):
    fd = event.allocate(ns, event.EVENT2, value, event.NONBLOCK, linux=linux)
    create.lifetime.entry(ns.ctx, 1, None)
    return fd


def allocate(ns, nr, arg, *, full=False, linux=None):
    args = TAG | arg, MASK, MASK, MASK
    page = bytearray(frames.PAGE)
    ctx = bytearray(ns.ctx)
    valid = 0 < arg < 1 << 31 if nr == CREATE else arg in (0, event.CLOEXEC)
    rc = -22 if not valid else -28 if full else 1
    if rc == 1:
        graph = create.GRAPH
        struct.pack_into("<4Q", ctx, graph + 32, 1, 2, 3, 0)
        clo = nr == CREATE1 and arg == event.CLOEXEC
        struct.pack_into("<2Q", ctx, graph + 272, 1, int(clo))
        struct.pack_into("<6Q", ctx, graph + 432, 1, 2, 0, 3, 0, 1)
        generation, = struct.unpack_from("<Q", ctx, POLL_DATA - 16)
        struct.pack_into("<2Q4096x", ctx, POLL_DATA - 16, generation + 1, 0)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8, 0o100600)
        struct.pack_into("<Q", ctx, memfd.STATE + 8, event.MARKER + 2)
        ctx[119648:119680] = bytes(32)
        ctx[120400:121104] = bytes(704)
        struct.pack_into("<Q", ctx, 122136, 0)
        ctx[122745] = 0
    if linux:
        actual = sem.syscall(linux, nr, *args[:1])
        require((rc == 1 and actual >= 0) or (actual == rc < 0), "Linux epoll allocation")
    sem.frame_check(ns, nr, args, page, page, ctx, rc)
    return actual if linux else rc


def registered(ctx):
    key, epoch, flags, data = struct.unpack_from("<4Q", ctx, POLL_DATA)
    generation, = struct.unpack_from("<Q", ctx, COUNTER - 16)
    marker, = struct.unpack_from("<Q", ctx, memfd.STATE)
    live = key == 1 and epoch == generation and marker in (event.MARKER, event.MARKER + 1)
    return live, flags, data


def apply(ctx, op, fd, flags, data, ptr, epfd):
    if op != DELETE and not BASE <= ptr <= BASE + 4084:
        return -14
    if epfd > 1 or fd > 1:
        return -9
    if epfd != 1 or fd != 0 or op not in (ADD, DELETE, MODIFY):
        return -22
    live, _, _ = registered(ctx)
    if live and op == ADD:
        return -17
    if not live and op != ADD:
        return -2
    if op == DELETE:
        ctx[POLL_DATA:POLL_DATA + 32] = bytes(32)
    elif flags > 31:
        return -95
    else:
        generation, = struct.unpack_from("<Q", ctx, COUNTER - 16)
        struct.pack_into("<4Q", ctx, POLL_DATA, 1, generation, flags, data)
    return 0


def ctl(ns, op, flags=IN, data=COOKIE, *, ptr=BASE + 3, target=0, epfd=1, linux=None):
    page = bytearray(frames.PAGE)
    ctx = bytearray(ns.ctx)
    if BASE <= ptr <= BASE + 4084:
        struct.pack_into("<IQ", page, ptr - BASE, flags, data)
    rc = apply(ctx, op, target, flags, data, ptr, epfd)
    args = TAG | epfd, TAG | op, TAG | target, ptr
    if linux:
        libc, real, eventfd = linux
        require(epfd == 1 and target == 0 and rc != -95 and
                (not ptr or BASE <= ptr <= BASE + 4084), "Linux control scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        at = C.addressof(buf) + ptr - BASE if ptr else 0
        got = sem.syscall(libc, CTL, real, op, eventfd, at)
        require(got == rc and buf.raw == page, f"Linux epoll_ctl {args} got {got} expected {rc}")
    sem.frame_check(ns, CTL, args, page, page, ctx, rc)


def ready(ctx):
    live, flags, data = registered(ctx)
    value, = struct.unpack_from("<Q", ctx, COUNTER)
    mask = (IN if value else 0) | (OUT if value < MASK - 1 else 0)
    return (flags & mask if live else 0), data


def wait(ns, *, ptr=BASE + 101, maximum=1, timeout=0, epfd=1, linux=None):
    page = bytearray(frames.PAGE)
    expected = page.copy()
    selected, data = ready(ns.ctx)
    if epfd > 1:
        rc = -9
    elif epfd != 1 or not 1 <= maximum <= 178956970:
        rc = -22
    elif not selected:
        rc = 0 if not timeout else -95
    elif not BASE <= ptr <= BASE + 4084:
        rc = -14
    else:
        rc = 1
        struct.pack_into("<IQ", expected, ptr - BASE, selected, data)
    args = TAG | epfd, ptr, TAG | maximum, TAG | timeout
    if linux:
        libc, real, _ = linux
        require(epfd == 1 and timeout == 0 and (not ptr or BASE <= ptr <= BASE + 4084),
                "Linux wait scope")
        buf = C.create_string_buffer(bytes(page), len(page))
        got = sem.syscall(libc, WAIT, real, C.addressof(buf) + ptr - BASE if ptr else 0,
                          maximum, timeout)
        require(got == rc and buf.raw == expected, f"Linux epoll_wait {args} got {got} expected {rc}")
    sem.frame_check(ns, WAIT, args, page, expected, bytearray(ns.ctx), rc)


def host_checks(path):
    ns = create.sx.namespace(path)
    for nr, arg in itertools.product((CREATE, CREATE1), (0, 1, 2, event.CLOEXEC, 1 << 31, LOW)):
        prepare(ns)
        allocate(ns, nr, arg)
    prepare(ns, 3)
    allocate(ns, CREATE1, event.CLOEXEC)
    allocate(ns, CREATE, 1, full=True)
    ctl(ns, ADD)
    for i in range(4097):
        ctl(ns, MODIFY, 5, MASK - i, ptr=BASE + i)
        wait(ns, ptr=BASE + i)
    for epfd, target, op, ptr in itertools.product((0, 1, 2, LOW), (0, 1, 2, LOW),
                                                   (0, 1, 2, 3, 4, LOW), (0, BASE + 1)):
        ctl(ns, op, target=target, epfd=epfd, ptr=ptr)
    prepare(ns)
    allocate(ns, CREATE, 1)
    ctl(ns, ADD)
    for count, mask in itertools.product((0, 1, MASK - 1), (*range(32), LOW)):
        struct.pack_into("<Q", ns.ctx, COUNTER, count)
        ctl(ns, MODIFY, mask)
        for maximum, timeout in itertools.product((0, 1, 2, 178956971, LOW), (0, 5, LOW)):
            wait(ns, maximum=maximum, timeout=timeout)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    for nr, arg in ((CREATE, 0), (CREATE, LOW), (CREATE1, 1)):
        prepare(ns)
        allocate(ns, nr, arg, linux=libc)
    for nr, arg in ((CREATE, 1), (CREATE1, 0), (CREATE1, event.CLOEXEC)):
        fd = prepare(ns, linux=libc)
        epfd = allocate(ns, nr, arg, linux=libc)
        try:
            linux = libc, epfd, fd
            wait(ns, linux=linux)
            for op in (DELETE, MODIFY, ADD, ADD):
                ctl(ns, op, linux=linux)
            for value in (0, 7, MASK - 1):
                if value:
                    event.io(ns, event.WRITE, value=value, linux=(libc, fd))
                for flags in (0, IN, OUT, 5, 31):
                    ctl(ns, MODIFY, flags, COOKIE + flags, linux=linux)
                    for ptr in (BASE + 1, BASE + 4084):
                        wait(ns, ptr=ptr, linux=linux)
                if value:
                    event.io(ns, event.READ, linux=(libc, fd))
            for n in (0, LOW):
                wait(ns, maximum=n, linux=linux)
            ctl(ns, DELETE, ptr=0, linux=linux)
            wait(ns, linux=linux)
        finally:
            os.close(epfd)
            os.close(fd)
    print(json.dumps(ns.calls))


def setup():
    code, page = queue.setup()

    def word(at, value):
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<Q", page, at, value)

    word(0, int.from_bytes(b"alpha", "little"))
    word(8, int.from_bytes(b"beta", "little"))
    word(27, 7)
    for at, mask, cookie in ((53, IN, COOKIE), (71, 5, COOKIE + 1)):
        word(at, mask)
        word(at + 4, cookie)
    return code, page


def workload():
    code, page = setup()
    for at, flags, data in ((101, IN, COOKIE), (121, 5, COOKIE + 1),
                            (141, OUT, COOKIE + 1), (161, OUT, COOKIE + 1),
                            (181, 5, COOKIE + 1)):
        struct.pack_into("<IQ", page, at, flags, data)
    struct.pack_into("<Q", page, 211, 7)
    calls = [
        (CREATE, (0,), -22), (CREATE1, (3,), -22), (CREATE1, (0,), -28),
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
        (event.EVENT2, (0, event.NONBLOCK), 0), (CREATE1 | TAG, (TAG | event.CLOEXEC,), 1),
        (72, (1, 1, 0), 1), (72, (1, 3, 0), 2), (WAIT, (1, BASE + 101, 1, 0), 0),
        (CTL, (1, ADD, 0, 0), -14), (CTL, (1, ADD, 0, BASE + 53), 0),
        (CTL, (1, ADD, 0, BASE + 53), -17), (WAIT, (1, BASE + 101, 1, 0), 0),
        (1, (0, BASE + 27, 8), 8), (WAIT, (1, BASE + 101, 1, 0), 1),
        (CTL, (1, MODIFY, 0, BASE + 71), 0), (WAIT, (1, BASE + 121, 1, 0), 1),
        (0, (0, BASE + 211, 8), 8), (WAIT, (1, BASE + 141, 1, 0), 1),
        (32, (0,), 2), (3, (0,), 0), (WAIT, (1, BASE + 161, 1, 0), 1),
        (3, (2,), 0), (WAIT, (1, BASE + 181, 1, 0), 0),
        (event.EVENT, (3,), 0), (WAIT, (1, BASE + 181, 1, 0), 0),
        (CTL, (1, MODIFY, 0, BASE + 53), -2), (CTL, (1, ADD, 0, BASE + 71), 0),
        (WAIT, (1, BASE + 181, 1, 0), 1), (CTL, (1, DELETE, 0, 0), 0),
        (WAIT, (1, BASE + 181, 1, 0), 0), (436, (0, 1, 0), 0),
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
    (output / "event_poll-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

