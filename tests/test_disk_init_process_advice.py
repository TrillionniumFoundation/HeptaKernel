#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cross-check process_madvise with self pidfds and an overlapping user vector."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import mmap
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
import test_disk_init_zero_sleep as parent
from test_disk_init_credential_guest import check
from build_disk_init_process_advice import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
ADVISE, LOCK = 440, 122728
LOW = 0xffffffff
SELF, GROUP = LOW - 9999, LOW - 10000
WARM, DROP, READ, WRITE, FORCE = 3, 4, 22, 23, 24
MODES = WARM, DROP, READ, WRITE, FORCE
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA = {ADVISE}
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=METADATA):
    report = tasks.process.route.selector_checks(library, extra=DIRECT | extra, prctl=OPTIONS)
    for name, direct, options in (("process", DIRECT, OPTIONS), ("accounting", LOCAL, COMMANDS)):
        selector = getattr(C.CDLL(str(library)), name + "_route")
        selector.argtypes = [C.c_uint64, C.c_uint64]
        selector.restype = C.c_uint8
        for nr, cmd in itertools.product((*range(512), LOW), (*range(128), LOW)):
            expected = nr in direct or (nr == 157 and cmd in options)
            require(selector(nr, cmd) == int(expected), f"{name} route {nr} {cmd}")
        report[name + "_cases"] = 513 * 129
    return report


def mapped(ptr, count):
    return BASE <= ptr and ptr + count * 16 <= BASE + 4096


def oracle(fd, ptr, count, mode, flags, items, lock):
    if flags or count > 1024:
        return -22
    if count and not mapped(ptr, count):
        return -14
    for addr, size in items:
        if size >= 1 << 63:
            return -22
        if addr >= 1 << 47 or addr + size > 1 << 47:
            return -14
    if fd not in (SELF, GROUP):
        return -9
    if mode not in MODES:
        return -95 if mode <= 4 or 8 <= mode <= 25 or 100 <= mode <= 103 else -22
    left, done = sum(size for addr, size in items), 0
    for addr, size in items:
        if not left:
            break
        if addr % 4096:
            return done or -22
        if not size:
            continue
        if addr < BASE:
            return done or -12
        if addr != BASE or size > 4096:
            return done or -95
        if mode == DROP and lock:
            return done or (-5 if lock > 2 else -22)
        done += size
        left -= size
    return done


def verify(ns, fd, mode, items, ptr=BASE + 3, *, flags=0, lock=0, linux=None):
    count = len(items)
    page = bytearray(frames.PAGE)
    struct.pack_into("<Q", ns.ctx, LOCK, lock)
    if mapped(ptr, count):
        for i, pair in enumerate(items):
            struct.pack_into("<QQ", page, ptr - BASE + 16 * i, *pair)
    rc = oracle(fd, ptr, count, mode, flags, items, lock)
    args = TAG | fd, ptr, count, TAG | mode, TAG | flags
    erased = rc > 0 and mode in (DROP, FORCE)
    expected = bytes(4096) if erased else page
    if linux:
        libc, memory = linux
        require(not lock and rc != -95 and mapped(ptr, count), "Linux vector scope")
        at = C.addressof(C.c_char.from_buffer(memory))
        memory[:] = page
        for i, (addr, length) in enumerate(items):
            require(BASE <= addr <= BASE + 1 and length <= 4096 - (addr - BASE),
                    "Linux private mapping span")
            struct.pack_into("<Q", memory, ptr - BASE + i * 16, at + addr - BASE)
        wanted = bytes(4096) if erased else memory[:]
        got = sem.syscall(libc, ADVISE, args[0], at + ptr - BASE, *args[2:])
        require(got == rc and memory[:] == wanted,
                f"Linux process_madvise {args} {items} got {got} expected {rc}")
    sem.frame_check(ns, ADVISE, args, page, expected, bytearray(ns.ctx), rc)


def vectors():
    one, zero, bad = (BASE, 1), (BASE, 0), (BASE + 1, 1)
    return ((), (one,), ((BASE, 4096),), (zero,), (bad,), (one, bad),
            (bad, one), (one, zero, one), ((BASE, 7), (BASE, 4096)),
            ((BASE + 1, 0), one), (one, (BASE + 1, 0)))


def host_checks(path):
    ns = sem.fixture(path)
    for offset in range(4097):
        verify(ns, SELF, WARM, ((BASE, 17),), BASE + offset)
        verify(ns, GROUP, DROP, ((BASE, 1), (BASE, 13)), BASE + offset)
    extra = (((0, 1),), ((BASE, 4097),), ((MASK, 1),), ((BASE, MASK),),
             ((BASE, 1), (MASK, 1)), ((BASE + 4096, 1),))
    for fd, mode, items, lock, flags in itertools.product(
            (SELF, GROUP, 0, LOW), (*MODES, 0, 5, 25, 100, LOW), (*vectors(), *extra),
            (0, 1, 2, 3), (0, 1)):
        verify(ns, fd, mode, items, lock=lock, flags=flags)
    for count in (0, 1, 256, 257, 1024, 1025):
        for ptr in (0, BASE, BASE - 1, MASK):
            verify(ns, SELF, DROP, ((BASE, 4096),) * count, ptr)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = sem.fixture(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as memory:
        linux = libc, memory
        for fd, mode, items, ptr in itertools.product(
                (SELF, GROUP), MODES, vectors(), (BASE + 3, BASE + 4048)):
            verify(ns, fd, mode, items, ptr, linux=linux)
        for count in (8, 9, 256):
            verify(ns, GROUP, WARM, ((BASE, 1),) * count, BASE, linux=linux)
        verify(ns, LOW, DROP, ((BASE, 1),), linux=linux)
        verify(ns, GROUP, DROP, ((BASE, 1),), flags=1, linux=linux)
        verify(ns, GROUP, 5, ((BASE, 1),), linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code, _ = queue.setup()
    page = bytearray(4096)
    ptr = BASE + 3
    code.extend(["movq $0x600000, 0x600003", "movq $7, 0x60000b",
                 "movq $0x600000, 0x600013", "movq $4096, 0x60001b"])
    calls = [
        (ADVISE | TAG, (TAG | SELF, ptr, 2, TAG | DROP, TAG), 4103),
        (ADVISE, (GROUP, ptr, 2, WARM, 0), 3),
        (ADVISE, (SELF, ptr, 1, READ, 0), 1),
        (ADVISE, (SELF, ptr, 3, WRITE, 0), 3),
        (ADVISE, (SELF, ptr + 32, 1, DROP, 0), -22),
        (ADVISE, (SELF, MASK, 0, WARM, 0), 0),
        (ADVISE, (SELF, 0, 1, WARM, 0), -14),
        (ADVISE, (SELF, 0, 1025, DROP, 0), -22),
        (ADVISE, (SELF, ptr, 1, 5, 0), -22),
        (ADVISE, (GROUP, ptr, 1, WARM, 1), -22),
        (ADVISE, (LOW, ptr, 2, DROP, 0), -9),
        (ADVISE, (GROUP, BASE + 4065, 2, WARM, 0), -14),
        (149, (BASE, 4096), 0), (ADVISE, (SELF, ptr, 2, DROP, 0), -22),
        (150, (BASE, 4096), 0), (ADVISE, (GROUP, ptr, 2, READ, 0), 3),
    ]
    for index, (nr, args, rc) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        offset = 2048 + index * 8
        code.extend(["syscall", f"movq %rax, {BASE + offset:#x}"])
        struct.pack_into("<q", page, offset, rc)
        if index == 0:
            for j, addr in enumerate((BASE, BASE, BASE + 1)):
                at = 3 + 16 * j
                code.extend([f"movq ${addr:#x}, {BASE + at:#x}",
                             f"movq ${j + 1}, {BASE + at + 8:#x}"])
                struct.pack_into("<QQ", page, at, addr, j + 1)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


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
    (output / "process_advice-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

