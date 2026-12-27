#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare owner permission decisions with Linux access-family calls."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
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
import test_disk_init_directories as dirs
import test_disk_init_directory_statx as sx
import test_disk_init_directory_chmod as chmod
from test_disk_init_credential_guest import check
from build_disk_init_access import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
P = BASE + 11
ROOT_COMPONENTS = ContextVar("access_root_components", default=False)


@contextmanager
def root_components(enabled):
    """Scope dot-component expectations to the corresponding RAM root profiles."""
    token = ROOT_COMPONENTS.set(enabled)
    try:
        yield
    finally:
        ROOT_COMPONENTS.reset(token)


def access_result(granted, mode):
    return 0 if granted & mode == mode else -13


def arguments(nr, mode, flags=0, fd=CWD, ptr=P):
    if nr == 21:
        return ptr, TAG | mode
    args = TAG | fd, ptr, TAG | mode
    return args if nr == 269 else (*args, TAG | flags)


def host_checks(path, *, file_modes=False, files=False):
    ns = sx.namespace(path)
    for i, mode in itertools.product(range(8), range(8)):
        name = f"dir{i}".encode()
        for extra in (0, 0o077, 0o7000, 0o7077):
            bits = (i << 6) | extra
            ns.verify(90, (P, bits), 0, name, slot=i, mode=bits)
            expected = access_result(i, mode)
            for flags in (0, 0x100, 0x200, 0x300, 0x1000, 0x1100, 0x1200, 0x1300):
                ns.verify(439 | TAG, arguments(439, mode, flags), expected, name)
                ns.verify(439, arguments(439, mode, flags, MASK), expected, b"/" + name)
            for nr in (21, 269):
                ns.verify(nr | TAG, arguments(nr, mode), expected, name)
    for mode in range(8):
        expected = access_result(6, mode)
        for nr, name in itertools.product((21, 269, 439), (b"alpha", b"/beta")):
            ns.verify(nr, arguments(nr, mode), expected, name)
        for fd in (0, 1, 5, 7):
            ns.verify(439, arguments(439, mode, 0x1000, fd), expected, b"")
            ns.verify(439, arguments(439, mode, 0, fd), -20, b"alpha")
        ns.verify(439, arguments(439, mode, 0x1000, 6), -9, b"")
        ns.verify(269, arguments(269, mode, fd=6), -9, b"alpha")
        ns.verify(439, arguments(439, mode, 0x1300), 0, b"")
        ns.verify(21, arguments(21, mode), 0, b"/")
        ns.verify(21, arguments(21, mode), -2, b"")
        ns.verify(21, arguments(21, mode), -2, b"missing")
    for p in (0, BASE - 1, BASE + 4095, BASE + 4096, BASE + (1 << 32), MASK):
        for nr in (21, 269, 439):
            ns.verify(nr, arguments(nr, 0, ptr=p), -14)
            ns.verify(nr, arguments(nr, 8, ptr=p), -22)
        for flags in (1, 0x800, 0x1001, 0x80000000):
            ns.verify(439, arguments(439, 0, flags, ptr=p), -22)
    dot = 0 if ROOT_COMPONENTS.get() else -95
    for name, result in ((b"a/b", -95), (b".", dot), (b"a" * 32, -36)):
        ns.verify(269, arguments(269, 0), result, name)
    ns.ctx[dirs.DIR + 1] = 0xff
    ns.verify(21, arguments(21, 0), -5, b"dir0")
    return dict(frames=ns.calls, retained=chmod.host_checks(path, file_modes=file_modes, files=files))


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    matches = 0
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        name = b"dir0"
        os.mkdir(name, 0)
        # Hosts with a DAC override bypass owner denials on directories.
        overrides = os.access(name, os.R_OK)
        for owner in range(8):
            mode = (owner << 6) | 0o077
            os.chmod(name, mode)
            ns.verify(90, (P, mode), 0, name, slot=0, mode=mode)
            for need in range(8):
                if overrides and access_result(owner, need):
                    continue
                for nr, flags in ((21, 0), (269, 0), (439, 0), (439, 0x100), (439, 0x200),
                                  (439, 0x1300)):
                    args = arguments(nr, need, flags)
                    host = [C.c_char_p(name) if arg == P else C.c_ulong(arg) for arg in args]
                    value = linux.syscall(nr, *host)
                    rc = -C.get_errno() if value == -1 else value
                    ns.verify(nr, args, rc, name)
                    matches += 1
        with open("alpha", "wb") as file:
            os.fchmod(file.fileno(), 0o600)
            for mode in range(8):
                value = linux.syscall(439, file.fileno(), C.c_char_p(b""), mode, 0x1000)
                rc = -C.get_errno() if value == -1 else value
                ns.verify(439, arguments(439, mode, 0x1000, 1), rc, b"")
                matches += 1
        for raw_name, mode, flags in ((b"missing", 0, 0), (b"", 1, 0), (None, 0, 0x1000),
                                      (None, 8, 0), (None, 0, 1), (None, 0, 0x800)):
            value = linux.syscall(439, -100, C.c_char_p(raw_name), mode, flags)
            require(value == -1, "unexpected Linux success")
            rc = -C.get_errno()
            ns.verify(439, arguments(439, mode, flags, ptr=P if raw_name is not None else 0),
                      rc, raw_name or b"")
            matches += 1
        os.chdir("..")
    print(json.dumps(dict(matches=matches, dac_override=overrides)))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"item"), (16, b"/next")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, empty = BASE + 8, BASE + 16, BASE + 5
    calls = [
        (21, (a, 0), -2),
        (83, (a, 0o500), 0),
        (21, (a, 0), 0),
        (21, (a, 5), 0),
        (269, (CWD, a, 2), -13),
        (439, (CWD, a, 7, 0x100), -13),
        (90, (a, 0o277), 0),
        (439 | TAG, (CWD | TAG, a, 2 | TAG, 0x1300 | TAG), 0),
        (21, (a, 4), -13),
        (82, (a, b), 0),
        (269, (MASK, b, 2), 0),
        (21, (a, 0), -2),
        (21, (BASE, 6), 0),
        (21, (BASE, 1), -13),
        (2, (BASE, 0, 0), 0),
        (439, (0, empty, 2, 0x1000), 0),
        (439, (0, empty, 1, 0x1000), -13),
        (439, (0, BASE, 0, 0), -20),
        (439, (CWD, empty, 7, 0x1000), 0),
        (3, (0,), 0),
        (439, (0, empty, 0, 0x1000), -9),
        (439, (CWD, 0, 0, 0x800), -22),
        (21, (0, 8), -22),
        (21, (MASK, 0), -14),
        (84, (b,), 0),
        (21, (b, 0), -2),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10"), (nr, *args)):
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
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=60)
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
    (output / "access-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
