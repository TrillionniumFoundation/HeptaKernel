#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare filesystem type enumeration with the Linux sysfs system call."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_process_ops as tasks
import test_disk_init_lockall as locks
import test_disk_init_futex_words as words
from test_disk_init_credential_guest import check
from build_disk_init_sysfs import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SYSFS, NAME, LOW = 139, b"hkfs" + bytes(1), 0xffffffff
DIRECT = {*locks.DIRECT, SYSFS}
OPTIONS = locks.OPTIONS
abi_checks = locks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def apply(page, args):
    option, arg, dest = args
    option &= LOW
    if option == 3:
        return 1
    if option == 1:
        pos = arg - BASE
        if not 0 <= pos < 4096:
            return -14
        end = page.find(0, pos)
        if end < 0:
            return -14 if pos else -22
        return 0 if page[pos:end + 1] == NAME else -22
    if option != 2 or arg & LOW:
        return -22
    start = dest - BASE
    if not 0 <= start < 4096:
        return -14
    count = min(5, 4096 - start)
    page[start:start + count] = NAME[:count]
    return 0 if count == 5 else -14


def verify(ns, args, name=None, native=None):
    page = bytearray(frames.PAGE)
    if name is not None:
        start = args[1] - BASE
        if 0 <= start < 4096:
            payload = name[:4096 - start]
            page[start:start + len(payload)] = payload
    expected = bytearray(page)
    rc = apply(expected, args)
    if native is not None:
        require(native == rc, f"Linux sysfs {args} got {native} wanted {rc}")
    words.verify(ns, SYSFS, args, rc, page, expected)


def host_checks(library):
    ns = create.sx.namespace(library)
    for offset in range(4097):
        verify(ns, (1, BASE + offset, MASK), NAME)
        verify(ns, (TAG | 2, TAG, BASE + offset))
    for word in (0, MASK, 1, BASE - 1, BASE, BASE + 4089, BASE + 4095, BASE + 4096):
        for option in range(6):
            verify(ns, (option, word, MASK))
    for name in (b"", b"A", b"hkf", b"HKFS", b"hkfs", b"hkfs1", b"hkfs" + bytes(1) + b"x"):
        verify(ns, (1, BASE + 41, MASK), name + bytes(1))
    verify(ns, (1, BASE, MASK), b"x" * 4096)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def invoke(option, arg, out):
        result = linux.syscall(SYSFS, C.c_ulong(option), C.c_ulong(arg), C.c_ulong(out))
        return -C.get_errno() if result == -1 else result

    count = invoke(3, MASK, MASK)
    require(1 <= count < 65536, "Linux sysfs enumeration unavailable")
    verify(ns, (3, MASK, MASK), native=int(count > 0))
    for i in range(8):
        slot = i % count
        storage = C.create_string_buffer(frames.PAGE, 4096)
        dest = C.addressof(storage) + 13
        rc = invoke(2 | TAG, slot | TAG, dest)
        require(rc == 0, f"Linux sysfs lookup {slot}")
        end = storage.raw.index(0, 13)
        require(end > 13 and storage.raw[:13] == frames.PAGE[:13]
                and storage.raw[end + 1:] == frames.PAGE[end + 1:], "Linux sysfs bounds")
        verify(ns, (2 | TAG, TAG, BASE + 13), native=rc)
        index = invoke(1, dest, MASK)
        require(index == slot, "Linux name did not round-trip")
        verify(ns, (1, BASE + 13, MASK), NAME, native=index - slot)
    for option, arg, out in itertools.product((0, 1, 2, 4, MASK), (0, MASK), (0, MASK)):
        verify(ns, (option, arg, out), native=invoke(option, arg, out))
    for name in (bytes(1), b"not-a-registered-filesystem" + bytes(1), b"x" * 4096):
        token = C.create_string_buffer(name)
        verify(ns, (1, BASE, 0), name, native=invoke(1, C.addressof(token), 0))
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    cases = [(3, MASK, MASK), (1, BASE, 0), (2, TAG, BASE + 17), (TAG | 1, BASE + 17, 0),
             (2, 1, MASK), (1, MASK, MASK), (2, 0, MASK), (2, 0, BASE + 4091),
             (1, BASE + 4091, 0), (2, 0, BASE + 4092), (1, BASE + 4092, 0),
             (1, BASE + 18, 0), (4, 0, BASE), (0, 0, 0)]
    calls = [(SYSFS | TAG, args, apply(page, args)) for args in cases]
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
    (output / "sysfs-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
