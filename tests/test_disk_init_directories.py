#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the HIA directory table against raw Linux calls and both boot guests."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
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
import test_disk_init_task_controls as task
from test_disk_init_credential_guest import check
from build_disk_init_directories import build, require

BASE, MASK, TAG = frames.BASE, frames.MASK, task.TAG
CWD = 0xffffff9c
DIR = 119072


def metadata(slot, mode):
    return struct.pack("<QQQIIIIQqqq72x", 1, 3 + slot, 2, 0o40000 | mode,
                       0, 0, 0, 0, 0, 4096, 0)


def row(name, mode):
    return struct.pack("<QQ32s", 0o40000 | mode, len(name), name)


class Namespace:
    def __init__(self, path):
        self.fn = task.subject(path)
        self.ctx = bytearray(frames.CONTEXT)
        struct.pack_into("<QQ32sQQ32s", self.ctx, 65600, 1, 5, b"alpha", 2, 4, b"beta")
        self.ctx[119456:119464] = b"sentinel"
        self.calls = 0

    def verify(self, nr, args, result, name=b"node", at=11, slot=None, mode=None,
               output=None, terminated=True):
        frame = frames.registers(nr, [*args[:3], *([0] * (3 - len(args)))])
        if len(args) == 4:
            frame[5] = args[3]
        page = bytearray(frames.PAGE)
        payload = name + (b"\0" if terminated else b"")
        page[at:at + len(payload)] = payload
        require(len(page) == 4096, "bad test data")
        roots = [struct.pack("<20Q", *frame), bytes(page), bytes(self.ctx)]
        buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY,
                                          len(data) + 128) for data in roots]
        arguments = [v for buf, data in zip(buffers, roots, strict=True)
                     for v in (C.byref(buf, 64), len(data))]
        require(self.fn(*arguments) == 0, "directory frame rejected")
        expected = bytearray(self.ctx)
        struct.pack_into("<18Q", expected, frames.SAVED, *(frame[i] for i in task.REGISTERS),
                         1, result & MASK)
        frame[14] = result & MASK
        if (nr & 0xffffffff) == 95:
            expected[task.STATE] = task.record(args[0] & 0o777)
        if slot is not None:
            if output is not None:
                page[output:output + 144] = metadata(slot, mode)
            else:
                value = bytes(48) if mode is None else row(name.lstrip(b"/"), mode)
                expected[DIR + slot * 48:DIR + (slot + 1) * 48] = value
        for i, (buf, data) in enumerate(zip(
                buffers, (struct.pack("<20Q", *frame), page, expected), strict=True)):
            if buf.raw != frames.CANARY + data + frames.CANARY:
                where = next(j for j, (a, b) in enumerate(zip(buf.raw[64:-64], data)) if a != b)
                raise ValueError(f"call {nr} {args} {name} expected {result}, "
                                 f"root {i} byte {where} actual {buf.raw[where+64]} "
                                 f"expected {data[where]}")
        self.ctx[:] = buffers[2].raw[64:-64]
        self.calls += 1


def host_checks(path):
    ns = Namespace(path)
    p = BASE + 11
    ns.verify(83, (p, 0o777), 0, slot=0, mode=0o755)
    ns.verify(95, (0o077,), 0o022)
    ns.verify(258, (0, p, 0o7777), 0, name=b"/absolute", slot=1, mode=0o1700)
    for offset in range(4096):
        options = dict(slot=0, mode=0o755, output=offset) if offset <= 3952 else {}
        rc = 0 if options else -14
        if offset % 2:
            ns.verify(262 | TAG, (CWD | TAG, p, BASE + offset, 0x1900 | TAG), rc, **options)
        else:
            ns.verify(4 if offset % 4 else 6, (p, BASE + offset), rc, **options)
    ns.verify(262, (CWD, p, BASE, 1), -22)
    for raw in (0, BASE - 1, BASE + 4096, BASE + (1 << 32), MASK):
        ns.verify(83, (raw, 0o700), -14)
        ns.verify(258, (CWD, raw, 0o700), -14)
        ns.verify(84, (raw,), -14)
        ns.verify(263, (CWD, raw, 512), -14)
        ns.verify(263, (CWD, raw, 513), -22)
        ns.verify(4, (p, raw), -14)
    for name in (b"alpha", b"/beta"):
        ns.verify(83, (p, 0o777), -17, name)
        ns.verify(84, (p,), -20, name)
    for name, rc in ((b"", -2), (b".", -95), (b"..", -95), (b"a/b", -95),
                     (b"A" * 32, -36), (b"/", -17)):
        ns.verify(83, (p, 0o700), rc, name)
    ns.verify(84, (p,), -16, b"/")
    ns.verify(258, (2, p, 0o700), -95)
    ns.verify(263, (CWD, p, 0), -21)
    ns.verify(87, (p,), -21)
    ns.verify(2, (p, 1), -21)
    ns.verify(257, (CWD, p, 0xc0, 0o777), -17)
    ns.verify(2, (p, 0), -95)
    for available in range(1, 32):
        ns.verify(83, (BASE + 4096 - available, 0), -14, b"z" * available,
                  at=4096 - available, terminated=False)
    for i in range(1, 32):
        name = bytes(range(128, 128 + i))
        ns.verify(83, (BASE + 4095 - i, 0o777), 0, name, at=4095 - i, slot=2, mode=0o700)
        ns.verify(84, (p,), 0, name, slot=2)
    for i in range(2, 8):
        ns.verify(83, (p, i << 6), 0, str(i).encode(), slot=i, mode=i << 6)
    ns.verify(83, (p, 0o777), -28, b"full")
    ns.verify(83, (p, 0o777), -17)
    ns.verify(84, (p,), 0, b"4", slot=4)
    ns.verify(258, (CWD, p, 0o777), 0, b"new", slot=4, mode=0o700)
    ns.verify(263, (CWD, p, 512), 0, b"new", slot=4)
    ns.verify(263, (CWD, p, 512), -2, b"new")
    for offset, value in ((65600, 7), (65608, 32), (119040, 1), (DIR + 1, 0), (DIR + 8, 32),
                          (DIR + 16, 47), (DIR + 47, 1), (DIR + 4 * 48 + 47, 3)):
        old = ns.ctx[offset]
        ns.ctx[offset] = value
        ns.verify(83, (p, 0o755), -5, b"broken")
        ns.ctx[offset] = old
    for offset in range(79280, 79312, 8):
        stopped = bytearray(ns.ctx)
        stopped[offset] = 1
        frame = frames.registers(83, (p, 0o777, 0))
        result = frames.invoke(ns.fn, frame, bytes(stopped))
        require(result == (17, struct.pack("<20Q", *frame), frames.PAGE, stopped), "stopped")
    return dict(frames=ns.calls, stopped=4, controls=task.host_checks(path))


def linux_child(path):
    ns = Namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    name = C.create_string_buffer(b"node")
    output = C.create_string_buffer(144)
    p = BASE + 11
    out = BASE + 93

    def run(nr, args, expected, **kw):
        translated = [C.byref(name) if arg == p else C.byref(output) if arg == out
                      else C.c_ulong(arg) for arg in args]
        result = linux.syscall(nr, *translated)
        rc = -C.get_errno() if result == -1 else result
        require(rc == expected, f"Linux {nr} got {rc} expected {expected}")
        if nr in (4, 6, 262):
            actual, = struct.unpack_from("<I", output.raw, 24)
            require(actual == 0o40000 | kw["mode"], "Linux directory mode")
        ns.verify(nr, args, rc, **kw)

    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.umask(0o022)
        previous = 0o022
        for mask in range(512):
            run(95, (TAG | mask,), previous)
            previous = mask
            requested = 0o7777 if mask % 3 == 0 else 0o777
            mode = requested & ~mask & 0o1777
            if mask % 2:
                run(258, (TAG | CWD, p, TAG | requested), 0, slot=0, mode=mode)
            else:
                run(83, (p, TAG | requested), 0, slot=0, mode=mode)
            run(83, (p, 0o700), -17)
            if mask % 3 == 0:
                run(262, (CWD, p, out, 0x100), 0, slot=0, mode=mode, output=93)
            else:
                run(4 if mask % 2 else 6, (p, out), 0, slot=0, mode=mode, output=93)
            run(263, (CWD, p, 0), -21)
            if mask % 2:
                run(84, (p,), 0, slot=0)
            else:
                run(263, (CWD, p, TAG | 512), 0, slot=0)
            run(84, (p,), -2)
        os.chdir("..")
    print(ns.calls)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"node"), (16, b"/node"), (24, b"next")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    p, absolute, other = BASE + 8, BASE + 16, BASE + 24
    calls = [
        (83, (BASE, 0o777), -17),
        (84, (BASE,), -20),
        (2, (BASE, 0, 0), 0),
        (83, (p, 0o777), 0),
        (258, (2, absolute, 0o777), -17),
        (4, (p, BASE + 101), 0),
        (95, (0o77,), 0o22),
        (258 | TAG, (CWD | TAG, other, TAG | 0o7777), 0),
        (6, (other, BASE + 301), 0),
        (262, (MASK, absolute, BASE + 3952, 256), 0),
        (2, (p, 1), -21),
        (263, (CWD, p, 0), -21),
        (87, (other,), -21),
        (263, (CWD, p, 513), -22),
        (263, (CWD, p, TAG | 512), 0),
        (84, (p,), -2),
        (4, (p, BASE + 601), -2),
        (258, (CWD, p, 0o733), 0),
        (4, (absolute, BASE + 601), 0),
        (4, (other, BASE + 3953), -14),
        (3, (0,), 0),
        (84, (other,), 0),
        (84, (absolute,), 0),
        (84, (absolute,), -2),
        (83, (MASK, 0o700), -14),
        (95, (0,), 0o77),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for at, slot, mode in ((101, 0, 0o755), (301, 1, 0o1700), (3952, 0, 0o755), (601, 0, 0o700)):
        page[at:at + 144] = metadata(slot, mode)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, qemu, output):
    output = output.resolve()
    result = build(compiler, output)
    library = output / "providers.so"
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=20)
    result["linux"] = int(matches)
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
    (output / "directory-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.qemu, args.output), sort_keys=True))
