#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check open status shared by aliases through Linux open and fcntl calls."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import fcntl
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
import test_disk_init_nonblock_open as opened
import test_disk_init_memfd_write as writes
import test_disk_init_file_status as status
from test_disk_init_credential_guest import check
from build_disk_init_open_status import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET, FIONBIO = status.GET, status.SET, status.FIONBIO
FLAGS, APPEND, NONBLOCK = status.FLAGS, status.APPEND, status.NONBLOCK
GRAPH, TMP = create.GRAPH, os.O_TMPFILE
CALLS = (2, 257, 437)
DSYNC, SYNC, FULL = os.O_DSYNC, os.O_SYNC, os.O_SYNC & ~os.O_DSYNC
NOFOLLOW, NOATIME, NOCTTY = os.O_NOFOLLOW, os.O_NOATIME, os.O_NOCTTY
IMMUTABLE = SYNC | NOFOLLOW
STORED = IMMUTABLE | NOATIME | NONBLOCK
abi_checks = writes.abi_checks


def initial(flags):
    return (flags & STORED) | (DSYNC if flags & FULL else 0)


def cases():
    extras = (DSYNC, FULL, SYNC, NOFOLLOW, NOATIME, NOCTTY,
              NOFOLLOW | NOATIME | FULL, NOATIME | NOCTTY | DSYNC)
    for nr, access, bits, common in itertools.product(
            CALLS, range(3), extras, (0, NONBLOCK | APPEND | os.O_CLOEXEC)):
        flags = access | bits | common
        yield nr, b"alpha", flags, 0
        yield nr, b"alpha", flags | os.O_CREAT, 0o600
        yield nr, b"fresh", flags | os.O_CREAT | os.O_EXCL, 0o620
        if access:
            yield nr, b".", flags | TMP | os.O_EXCL, 0o660


def host_checks(library):
    ns = create.sx.namespace(library)
    with create.creation_markers(True):
        for nr, name, flags, mode in cases():
            opened.prepare(ns, name != b"alpha")
            value = initial(flags)
            opened.verify(ns, nr, flags, name=name, mode=mode, stored=value)
            base = 0x8000 | (flags & 3) | (TMP if name == b"." else 0)
            status.verify(ns, 0, GET, base | value | (flags & APPEND))
            for setting in (0, NOATIME | APPEND | NONBLOCK, IMMUTABLE | NOCTTY, NOATIME):
                value = (value & IMMUTABLE) | (setting & (NOATIME | NONBLOCK))
                status.verify(ns, 0, SET, arg=setting, stored=value)
                status.verify(ns, 0, GET, base | value | (setting & APPEND))
                for control in (65536, 0):
                    value = (value & ~NONBLOCK) | (NONBLOCK if control else 0)
                    status.verify(ns, 0, FIONBIO, arg=control, stored=value)
                    status.verify(ns, 0, GET, base | value | (setting & APPEND))
    for nr, bit in itertools.product(CALLS, (NOFOLLOW, DSYNC, FULL, NOATIME, NOCTTY)):
        opened.prepare(ns, False)
        opened.verify(ns, nr, bit, name=b"absent", rc=-2)
        opened.verify(ns, nr, bit | os.O_DIRECTORY, rc=-20)
        opened.verify(ns, nr, bit | os.O_DIRECT, rc=-95)
        opened.verify(ns, nr, bit | os.O_CREAT | os.O_EXCL, mode=0o600, rc=-17)
    for corrupt in (FULL, FULL | NOFOLLOW, NOCTTY, 1, MASK):
        opened.prepare(ns, False)
        opened.verify(ns, 437, NOATIME, stored=NOATIME)
        struct.pack_into("<Q", ns.ctx, FLAGS, corrupt)
        for cmd in (GET, SET, FIONBIO):
            status.verify(ns, 0, cmd, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with create.creation_markers(True), tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.umask(0o022)
        Path("alpha").write_bytes(b"a" * 73)
        for nr, name, flags, mode in cases():
            opened.prepare(ns, name != b"alpha")
            ptr = C.c_char_p(name)
            payload = C.create_string_buffer(struct.pack("<3Q", flags, mode, 0))
            args = {2: (ptr, flags, mode), 257: (-100, ptr, flags, mode),
                    437: (-100, ptr, C.byref(payload), 24)}
            fd = linux.syscall(nr, *args[nr])
            require(fd >= 0, f"Linux {nr} {name!r} {flags:#x} errno {C.get_errno()}")
            alias = os.dup(fd)
            try:
                value = fcntl.fcntl(alias, GET)
                opened.verify(ns, nr, flags, name=name, mode=mode, stored=value & STORED)
                status.verify(ns, 0, GET, value)
                for setting in (0, NOATIME | APPEND | NONBLOCK, IMMUTABLE | NOCTTY, NOATIME):
                    rc = fcntl.fcntl(alias, SET, setting)
                    value = fcntl.fcntl(fd, GET)
                    status.verify(ns, 0, SET, rc, arg=setting, stored=value & STORED)
                    status.verify(ns, 0, GET, value)
                    for control in (65536, 0):
                        fcntl.ioctl(fd, FIONBIO, struct.pack("<I", control))
                        value = fcntl.fcntl(alias, GET)
                        status.verify(ns, 0, FIONBIO, arg=control, stored=value & STORED)
                        status.verify(ns, 0, GET, value)
            finally:
                os.close(alias)
                os.close(fd)
                if name == b"fresh":
                    os.unlink(name)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"."),
                      (32, b""), (40, b"abc")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, name, data = BASE, BASE + 8, BASE + 16, BASE + 40
    dot, how = BASE + 24, BASE + 80
    for off, value in ((80, NOFOLLOW | NOATIME | FULL | 2), (88, 0), (96, 0), (104, 1)):
        struct.pack_into("<Q", page, off, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    calls = [
        (437, (CWD, a, how, 24), 0),
        (72, (0, GET, 0), 0x8002 | NOFOLLOW | NOATIME | SYNC),
        (32, (0,), 1),
        (2, (a, NOCTTY | DSYNC, 0), 2),
        (72, (2, GET, 0), 0x8000 | DSYNC),
        (16, (1, FIONBIO, BASE + 104), 0),
        (72, (0, GET, 0), 0x8802 | NOFOLLOW | NOATIME | SYNC),
        (72, (1, SET, APPEND), 0),
        (72, (0, GET, 0), 0x8402 | NOFOLLOW | SYNC),
        (72, (2, GET, 0), 0x8000 | DSYNC),
        (72, (2, SET, NOFOLLOW | FULL | NOATIME), 0),
        (72, (2, GET, 0), 0x8000 | DSYNC | NOATIME),
        (3, (0,), 0),
        (72, (1, GET, 0), 0x8402 | NOFOLLOW | SYNC),
        (3, (1,), 0),
        (257, (CWD, b, NOCTTY, 0), 0),
        (72, (0, GET, 0), 0x8000),
        (3, (0,), 0),
        (87, (b,), 0),
        (257, (CWD, name, 0xc2 | NOFOLLOW | NOATIME, 0o600), 0),
        (72, (0, GET, 0), 0x8002 | NOFOLLOW | NOATIME),
        (1, (0, data, 3), 3),
        (72, (0, SET, DSYNC), 0),
        (72, (0, GET, 0), 0x8002 | NOFOLLOW),
        (3, (0,), 0),
        (87, (name,), 0),
        (2, (dot, 2 | TMP | NOATIME | FULL, 0o600), 0),
        (72, (0, GET, 0), 0x8002 | TMP | NOATIME | SYNC),
        (72, (0, SET, NONBLOCK), 0),
        (72, (0, GET, 0), 0x8802 | TMP | SYNC),
        (16, (0, FIONBIO, BASE + 96), 0),
        (72, (0, GET, 0), 0x8002 | TMP | SYNC),
        (436, (0, MASK, 0), 0),
        (2, (a, 2, 0), 0),
        (72, (0, GET, 0), 0x8002),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
    result["host"] = host_checks(library)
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
    (output / "open-status-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
