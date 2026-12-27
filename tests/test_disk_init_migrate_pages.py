#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check ordered mask imports for single-node migrate_pages."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import itertools
import json
from tempfile import TemporaryDirectory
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
import test_disk_init_home_node as home
import test_disk_init_futex_words as words
from test_disk_init_credential_guest import check
from build_disk_init_migrate_pages import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
MIGRATE = 256
SOURCE, TARGET = BASE + 13, BASE + 401
DIRECT = {*home.DIRECT, MIGRATE}
OPTIONS = home.OPTIONS
abi_checks = home.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def nodemask(page, ptr, width):
    if ptr == 0 or width == 1:
        return 0
    if width == 0 or width > 32769:
        return -22
    length = ((width - 1 + 63) // 64) * 8
    start = ptr - BASE
    if start < 0 or start + length > 4096:
        return -14
    nodes = int.from_bytes(page[start:start + length], "little") & ((1 << (width - 1)) - 1)
    if nodes >> 1024:
        return -22
    return nodes


def expected(page, args):
    pid, width, src, dst = args
    old = nodemask(page, src, width)
    if old < 0:
        return old
    new = nodemask(page, dst, width)
    if new < 0:
        return new
    if (pid & 0xffffffff) not in (0, 1):
        return -3
    if new & ~1:
        return -1
    return 0 if new else -22


def verify(ns, args, old=0, new=1, linux=None):
    page = bytearray(4096)
    for ptr, mask in zip(args[2:], (old, new)):
        if BASE <= ptr <= BASE + 4088:
            length = min(136, BASE + 4096 - ptr)
            page[ptr - BASE:ptr - BASE + length] = mask.to_bytes(136, "little")[:length]
    rc = expected(page, args)
    if linux:
        got, actual = linux(args, page)
        require((got, actual) == (rc, page), f"Linux {args} {old} {new} got {got} wanted {rc}")
    words.verify(ns, MIGRATE, args, rc, page, page)


def vectors():
    for width, old, new in itertools.product(
            (0, 1, 2, 3, 64, 65, 66, 129, 1025), (0, 1, 2, 3), (0, 1, 2, 3)):
        yield (0, width, SOURCE, TARGET), old, new
    for width in (1, 2, 65, 1025, 32769, 32770):
        for src, dst in itertools.product((0, BASE, MASK), (0, BASE, MASK)):
            yield (0, width, src, dst), 1, 1
    for pid in (MASK, TAG):
        for src, dst in itertools.product((0, SOURCE, MASK), (0, TARGET, MASK)):
            yield (pid, 65, src, dst), 1, 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for vector in vectors():
        verify(ns, *vector)
    for offset in range(4097):
        verify(ns, (TAG | 1, 65, 0, BASE + offset))
    for node in range(1025):
        for width in (node + 1, node + 2):
            verify(ns, (0, width, SOURCE, TARGET), 1, 1 | (1 << node))
    for width in range(1, 32770, 97):
        verify(ns, (1, width, BASE, BASE), 1, 1)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    # migrate_pages acts on the caller's entire address space. Do not let
    # shared libraries and unrelated Python mappings become part of the test.
    source = ROOT / "tests/fixtures/disk_init_migrate_oracle.S"
    with TemporaryDirectory(dir=path.resolve().parent) as tmp:
        exe = Path(tmp) / "migrate"
        subprocess.run(["cc", "-nostdlib", "-static", "-no-pie", "-Wl,-z,noexecstack",
                        f"-Wl,--section-start=.probe={BASE:#x}", source, "-o", exe], check=True)
        with subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            def call(args, data):
                child.stdin.write(struct.pack("<4Q", *args) + data)
                child.stdin.flush()
                result, = struct.unpack("<q", child.stdout.read(8))
                return result, child.stdout.read(4096)

            for vector in vectors():
                verify(ns, *vector, linux=call)
            child.stdin.close()
            require(child.stdout.read() == b"" and child.wait(timeout=5) == 0, "Linux reference exit")
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $512, %ecx", "movl $0x600000, %edi", "xorl %eax, %eax", "rep stosq"]
    page = bytearray(4096)
    for offset, word in ((13, 1), (401, 1), (409, 2), (529, 1), (709, 3)):
        code.append(f"movq ${word}, {BASE + offset:#x}")
        struct.pack_into("<Q", page, offset, word)
    cases = [
        (0, 65, SOURCE, TARGET), (TAG | 1, 66, SOURCE, TARGET), (0, 67, SOURCE, TARGET),
        (0, 1026, SOURCE, TARGET), (1, 2, 0, BASE + 709), (0, 3, 0, BASE + 709),
        (1, 65, TARGET, SOURCE), (0, 0, SOURCE, TARGET), (0, 1, MASK, MASK),
        (2, 65, SOURCE, TARGET), (2, 65, MASK, TARGET), (2, 65, SOURCE, MASK),
        (0, 65, SOURCE, 0), (1, 65, 0, TARGET), (0, 65, 0, BASE + 4089),
        (1, 32770, 0, TARGET), (1, 1025, 0, SOURCE),
    ]
    calls = [(MIGRATE | TAG, args, expected(page, args)) for args in cases]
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
    (output / "migrate-pages-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
