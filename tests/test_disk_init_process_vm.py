#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check self-directed I/O vectors and partial transfers through the native frame."""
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
import test_disk_init_child_processes as child
import test_disk_init_futex_words as words
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_process_vm import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
READ, WRITE = 310, 311
LOCAL, REMOTE, SCRATCH = 17, 179, 122432
LOW = 0xffffffff
DIRECT = {*child.DIRECT, READ, WRITE}
OPTIONS = child.OPTIONS
abi_checks = child.abi_checks


def encode(vec, base=BASE):
    return b"".join(struct.pack("<QQ", 0 if pos is None else base + pos, size)
                    for pos, size in vec)


def fixture(local, remote):
    page = bytearray(frames.PAGE)
    for pos, vec in ((LOCAL, local), (REMOTE, remote)):
        data = encode(vec)
        page[pos:pos + len(data)] = data
    page[512:1152] = bytes(range(64)) * 10
    page[1600:2240] = bytes(range(191, 127, -1)) * 10
    return page


def positions(vec):
    for pos, size in vec:
        for index in range(size):
            yield None if pos is None else pos + index


def transfer(page, nr, local, remote):
    src, dst = (local, remote) if nr == WRITE else (remote, local)
    copied = 0
    for read, write in zip(positions(src), positions(dst)):
        if read is None or write is None or not (0 <= read < 4096 and 0 <= write < 4096):
            return copied or -14
        page[write] = page[read]
        copied += 1
    return copied


def vectors(base):
    yield ()
    for n in (0, 1, 3, 16, 64, 200):
        yield ((base, n),)
    for n in range(1, 9):
        yield tuple((base + i * 45, (n + i * 13) % 37) for i in range(n))
    yield ((base, 5), (None, 0), (base + 83, 75))
    yield ((None, 3),)
    yield ((base, 12), (None, 20))
    yield ((None, 0), (base + 18, 14), (base, 7), (None, 1))


def arguments(nr, local, remote, *, pid=1, left=BASE + LOCAL, right=BASE + REMOTE,
              count=None, other=None, flags=0):
    return (TAG | pid, left, len(local) if count is None else count,
            right, len(remote) if other is None else other, flags)


def check_vectors(ns, nr, local, remote):
    page = fixture(local, remote)
    expected = bytearray(page)
    rc = transfer(expected, nr, local, remote)
    words.verify(ns, nr, arguments(nr, local, remote), rc, page, expected)


def host_checks(library):
    ns = create.sx.namespace(library)
    ns.ctx[SCRATCH - 8:SCRATCH] = b"previous"
    ns.ctx[SCRATCH + 256:SCRATCH + 264] = b"adjacent"
    for nr, local, remote in itertools.product((READ, WRITE), vectors(512), vectors(1600)):
        check_vectors(ns, nr, local, remote)
    for nr in (READ, WRITE):
        local, remote = ((512, 8),), ((1600, 8),)
        page = fixture(local, remote)
        for options, rc in (
                (dict(pid=0), -3), (dict(pid=LOW), -3), (dict(pid=2), -3),
                (dict(flags=1), -22), (dict(flags=1 << 32, left=MASK), -22),
                (dict(pid=2, count=0, left=0, right=0), 0),
                (dict(pid=2, other=0, right=0), 0), (dict(other=1 << 32), -22),
                (dict(left=0, other=0), -14), (dict(right=0, pid=2), -14),
                (dict(count=0, other=MASK), 0), (dict(left=BASE + 4081), -14),
                (dict(right=BASE + 4081), -14), (dict(count=1025), -22),
                (dict(count=9), -95), (dict(other=1024), -95)):
            args = arguments(nr, local, remote, **options)
            words.verify(ns, nr, args, rc, page, page)
        for at in range(0, 4096, 5):
            vec = ((at, 32), (None, 3))
            check_vectors(ns, nr, vec, ((1600, 17), (1650, 30)))
            check_vectors(ns, nr, ((512, 31), (578, 9)), vec)
        for position in range(0, 256, 8):
            ns.ctx[SCRATCH + position] = 0x41
            words.verify(ns, nr, arguments(nr, local, remote), -5, page, page)
            ns.ctx[SCRATCH + position] = 0
        for bad in (((512, 1 << 63),), ((512, 8), (None, MASK))):
            for left, right in ((bad, remote), (local, bad)):
                initial = fixture(left, right)
                words.verify(ns, nr, arguments(nr, left, right), -22, initial, initial)
        # The first write replaces the second vector descriptor.
        src = ((512, 16), (540, 20))
        dst = ((REMOTE + 16, 16), (1612, 20))
        check_vectors(ns, WRITE, src, dst)
        check_vectors(ns, READ, ((LOCAL + 16, 16), (1612, 20)), src)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    for nr, local, remote in itertools.product((READ, WRITE), vectors(512), vectors(1600)):
        page = fixture(local, remote)
        memory = C.create_string_buffer(bytes(page), 4096)
        left = C.create_string_buffer(encode(local, C.addressof(memory)))
        right = C.create_string_buffer(encode(remote, C.addressof(memory)))
        count = len(local) | (1 << 32)
        args = os.getpid(), C.addressof(left), count, C.addressof(right), len(remote), 0
        rc = linux.syscall(nr, *map(C.c_ulong, args))
        rc = -C.get_errno() if rc == -1 else rc
        words.verify(ns, nr, arguments(nr, local, remote, count=count), rc, page, memory.raw)
    for nr in (READ, WRITE):
        local, remote = ((512, 16),), ((1600, 17),)
        for options in (dict(left=0), dict(right=0), dict(count=0, right=0),
                        dict(other=1 << 32), dict(flags=1 << 32), dict(count=1025)):
            page = fixture(local, remote)
            memory = C.create_string_buffer(bytes(page), 4096)
            left = C.create_string_buffer(encode(local, C.addressof(memory)))
            right = C.create_string_buffer(encode(remote, C.addressof(memory)))
            args = arguments(nr, local, remote, **options)
            native = (os.getpid(), C.addressof(left) if args[1] else 0, args[2],
                      C.addressof(right) if args[3] else 0, *args[4:])
            result = linux.syscall(nr, *map(C.c_ulong, native))
            rc = -C.get_errno() if result == -1 else result
            words.verify(ns, nr, args, rc, page, memory.raw)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    local = ((512, 7), (None, 0), (540, 13))
    remote = ((1600, 12), (1620, 5), (1700, 10))
    short = ((1690, 3), (None, 8))
    end = ((4092, 10),)
    alias = ((LOCAL + 16, 16), (1840, 4))
    seed = ((592, 20),)
    records = ((LOCAL, encode(local)), (REMOTE, encode(remote)), (260, encode(short)),
               (320, encode(end)), (352, encode(alias)), (400, encode(seed)),
               (432, encode(((512, MASK),))), (512, bytes(range(64))),
               (592, bytes(range(64, 88))))
    for off, data in records:
        page[off:off + len(data)] = data
        for index in range(0, len(data), 8):
            value = int.from_bytes(data[index:index + 8], "little")
            code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off + index:#x}"])
    calls = []
    for nr, opts, expected in (
            (READ, dict(pid=0), -3), (WRITE, dict(pid=2), -3),
            (WRITE, dict(left=MASK, flags=1 << 32), -22),
            (READ, dict(count=0, left=0, right=0), 0),
            (READ, dict(pid=2, other=0), 0), (WRITE, dict(other=1 << 32), -22),
            (READ, dict(right=MASK), -14), (WRITE, dict(count=9), -95),
            (READ, dict(count=1, left=BASE + 432), -22)):
        calls.append((nr, arguments(nr, local, remote, **opts), expected))
    for nr, left, right, lp, rp in (
            (WRITE, local, remote, LOCAL, REMOTE),
            (READ, seed, remote, 400, REMOTE),
            (WRITE, local, short, LOCAL, 260),
            (WRITE, seed, end, 400, 320),
            (READ, local, end, LOCAL, 320),
            (WRITE, local, alias, LOCAL, 352)):
        args = arguments(nr, left, right, left=BASE + lp, right=BASE + rp)
        calls.append((nr | TAG, args, transfer(page, nr, left, right)))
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
    result["selector"] = route.selector_checks(library, extra=DIRECT, prctl=OPTIONS)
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
    (output / "process-vm-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
