#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check F_DUPFD_QUERY and F_CREATED_QUERY on open file descriptions."""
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
import test_disk_init_ofd_locks as ofd
import test_disk_init_file_status as status
import test_disk_init_nonblock_open as opened
from test_disk_init_credential_guest import check
from build_disk_init_fd_queries import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
DUP, CREATED = 1027, 1028
MARKERS = create.CREATED
abi_checks = ofd.abi_checks
verify = status.verify
LIVE = (0, 1, 5, 7)
SLOTS = tuple(range(10)) + (0xffffffff,)


def fixture(ns, same, shared, first, second):
    ofd.fixture(ns, same=same, shared=shared)
    ns.ctx[MARKERS - 8:MARKERS + 72] = b"previous" + bytes(64) + b"adjacent"
    struct.pack_into("<Q", ns.ctx, MARKERS + 8, first)
    if not shared:
        struct.pack_into("<Q", ns.ctx, MARKERS + 48, second)


def host_checks(library):
    ns = create.sx.namespace(library)
    for same, shared in ((False, False), (True, False), (True, True)):
        for first, second in itertools.product(range(2), repeat=2):
            fixture(ns, same, shared, first, second)
            for source, target in itertools.product(SLOTS, repeat=2):
                equal = shared or (source in (0, 7)) == (target in (0, 7))
                valid = source in LIVE and target in LIVE
                verify(ns, source, DUP, int(equal) if valid else -9, arg=target)
                mark = first if shared or source in (0, 7) else second
                verify(ns, source, CREATED, mark if source in LIVE else -9, arg=target)
    fixture(ns, True, False, 2, 0)
    verify(ns, 0, CREATED, -5)
    verify(ns, 0, DUP, 1, arg=7)
    ns.ctx[create.GRAPH + 40] ^= 255
    verify(ns, 0, DUP, -5, arg=1)
    verify(ns, 7, CREATED, -5)
    with create.creation_markers(True):
        for nr, name, flags, mode in opened.cases():
            opened.prepare(ns, name != b"alpha")
            opened.verify(ns, nr, flags, name=name, mode=mode)
            verify(ns, 0, CREATED, int(name == b"fresh"), arg=MASK)
            verify(ns, 0, DUP, 1)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def compare(fd, real, cmd, arg, target):
        result = linux.syscall(72, C.c_ulong(TAG | real), C.c_ulong(TAG | cmd),
                               C.c_ulong(TAG | target))
        rc = -C.get_errno() if result == -1 else result
        require(rc in (0, 1, -9), f"Linux fcntl command {cmd} returned {rc}")
        verify(ns, fd, cmd, rc, arg=arg)

    with tempfile.TemporaryDirectory() as root, create.creation_markers(True):
        os.chdir(root)
        os.umask(0o022)
        for nr, name, flags, mode in opened.cases():
            opened.prepare(ns, name != b"alpha")
            if name == b"alpha":
                Path("alpha").write_bytes(b"a" * 73)
            ptr = C.c_char_p(name)
            payload = C.create_string_buffer(struct.pack("<3Q", flags, mode, 0))
            args = {2: (ptr, flags, mode), 257: (-100, ptr, flags, mode),
                    437: (-100, ptr, C.byref(payload), 24)}
            fd = linux.syscall(nr, *args[nr])
            require(fd >= 0, f"Linux open {nr} {flags:#x} {name!r} failed {C.get_errno()}")
            try:
                opened.verify(ns, nr, flags, name=name, mode=mode)
                compare(0, fd, CREATED, MASK, MASK)
                compare(0, fd, DUP, 0, fd)
                compare(0, fd, DUP, MASK, MASK)
            finally:
                os.close(fd)
                if name == b"fresh":
                    os.unlink(name)
        for same, shared in ((False, False), (True, False), (True, True)):
            first = os.open("left", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            second = os.dup(first) if shared else os.open(
                "left" if same else "right", os.O_CREAT | os.O_RDWR, 0o600)
            table = {0: first, 7: os.dup(first), 1: second, 5: os.dup(second)}
            try:
                fixture(ns, same, shared, 1, int(not same))
                os.unlink("left")
                if not same:
                    os.unlink("right")
                for source, target in itertools.product(SLOTS, repeat=2):
                    real = table.get(source, MASK)
                    other = table.get(target, MASK)
                    compare(source, real, DUP, target, other)
                    compare(source, real, CREATED, target, other)
            finally:
                for fd in table.values():
                    os.close(fd)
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
    for at, number in ((123, os.O_CREAT | os.O_EXCL | 2), (131, 0o640), (139, 0)):
        struct.pack_into("<Q", page, at, number)
        code.extend([f"movabs ${number:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
    a, b, new, dot, empty, data = (BASE + i * 8 for i in range(6))
    calls = [
        (2, (a, os.O_CREAT | 2, 0o600), 0),
        (72 | TAG, (TAG, TAG | CREATED, MASK), 0),
        (72, (0, DUP, 0), 1),
        (72, (0, DUP, 7), -9),
        (87, (b,), 0),
        (437, (CWD, new, BASE + 123, 24), 1),
        (32, (1,), 2),
        (72, (1, CREATED, 0), 1),
        (72, (2, CREATED, MASK), 1),
        (72 | TAG, (2 | TAG, DUP | TAG, 1 | TAG), 1),
        (72, (1, DUP, 0), 0),
        (257, (CWD, new, os.O_CREAT | 2, 0o644), 3),
        (72, (3, CREATED, 0), 0),
        (72, (3, DUP, 1), 0),
        (87, (new,), 0),
        (72, (2, CREATED, 0), 1),
        (3, (1,), 0),
        (72, (2, DUP, 1), -9),
        (72, (2, CREATED, 0), 1),
        (33, (0, 2), 2),
        (72, (2, CREATED, 0), 0),
        (72, (2, DUP, 0), 1),
        (3, (3,), 0),
        (2, (dot, os.O_TMPFILE | 2, 0o600), 1),
        (72, (1, CREATED, 0), 0),
        (265, (1, empty, CWD, new, 4096), 0),
        (72, (1, CREATED, 0), 0),
        (3, (1,), 0),
        (87, (new,), 0),
        (85, (new, 0o600), 1),
        (72, (1, CREATED, 0), 1),
        (85, (new, 0o600), 3),
        (72, (3, CREATED, 0), 0),
        (72, (1, DUP, 3), 0),
        (436, (0, MASK, 0), 0),
        (2, (a, 0, 0), 0),
        (2, (new, 0, 0), 1),
        (72, (1, CREATED, 0), 0),
        (3, (1,), 0),
        (87, (new,), 0),
        (319, (data, 2), 1),
        (72, (1, CREATED, 0), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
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
    (output / "fd-queries-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
