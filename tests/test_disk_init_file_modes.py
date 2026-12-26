#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise per-inode modes through live x86-64 frames, Linux and boot guests."""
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
import test_disk_init_directories as dirs
import test_disk_init_directory_statx as sx
import test_disk_init_directory_chmod as chmod
import test_disk_init_truncate as truncate
from test_disk_init_credential_guest import check
from build_disk_init_file_modes import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
P, MODES = BASE + 11, 119472


def stat(inode, mode, size):
    return struct.pack("<QQQIIIIQqqq72x", 1, inode, 1, 0o100000 | mode, 0, 0, 0, 0,
                       size, 4096, 8)


def arguments(which, fd, mode, name):
    raw = TAG | 0o170000 | mode
    return ((90, (P, raw), name),
            (91, (TAG | fd, raw), name),
            (268, (CWD | TAG, P, raw), name),
            (452, (CWD | TAG, P, raw, 0x100 | TAG), name),
            (452, (TAG | fd, P, raw, 0x1100 | TAG), b""))[which]


def verify(ns, nr, args, name, *, inode=None, mode=None, output=None, data=None):
    frame = frames.registers(TAG | nr, tuple(args[:3]) + (0,) * (3 - len(args[:3])))
    if len(args) == 4:
        frame[5] = args[3]
    user = bytearray(frames.PAGE)
    user[11:12 + len(name)] = name + b"\0"
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(user), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + root + frames.CANARY,
                                      len(root) + 128) for root in roots]
    argv = [part for buf, root in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(root))]
    require(ns.fn(*argv) == 0, "mode frame rejected")
    struct.pack_into("<18Q", ctx, frames.SAVED, *(frame[i] for i in dirs.task.REGISTERS),
                     1, 0)
    frame[14] = 0
    if inode is not None:
        struct.pack_into("<Q", ctx, MODES + (inode - 1) * 8, 0o100000 | mode)
    if output is not None:
        user[output:output + len(data)] = data
        # Delegated stat calls also use the bridge's request and output scratch.
        ctx[65696:70112] = buffers[2].raw[64 + 65696:64 + 70112]
    for i, (buf, expected) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), user, ctx),
                                             strict=True)):
        if buf.raw != frames.CANARY + expected + frames.CANARY:
            pos = next(j for j, (a, b) in enumerate(zip(buf.raw[64:-64], expected)) if a != b)
            raise ValueError(f"{nr} {args} {name!r} root {i} byte {pos}, "
                             f"expected {expected[pos]}, got {buf.raw[64 + pos]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(path, *, files=False):
    ns = sx.namespace(path)
    ns.verify(95, (0o777,), 0o22)
    for i, name, fd, alias, size in ((1, b"alpha", 7, 0, 73), (2, b"/beta", 1, 5, 211)):
        for mode in range(0o2000):
            verify(ns, *arguments(mode % 5, fd, mode, name), inode=i, mode=mode)
            nr = (4, 5, 6, 262)[mode % 4]
            off = (mode * 71) % 3953
            args = (alias if nr == 5 else P, BASE + off)
            if nr == 262:
                args = CWD, P, BASE + off, 0
            verify(ns, nr, args, name, output=off, data=stat(i, mode, size))
            if mode & 1:
                sx.verify(ns, b"", alias, 0x1000, 0x7ff, sx.BUFFER, 0,
                          sx.statx(i, 0o100000 | mode, size), direct=False)
            else:
                sx.verify(ns, name, CWD, 0, 0x7ff, BASE + 3840, 0,
                          sx.statx(i, 0o100000 | mode, size), direct=False)
            need = mode & 7
            rc = 0 if (mode >> 6) & need == need else -13
            ns.verify(21, (P, need), rc, name)
            ns.verify(439, (alias, P, need, 0x1000), rc, b"")
    # Map names to the other inode and check that aliases still resolve by identity.
    struct.pack_into("<Q", ns.ctx, 65600, 2)
    struct.pack_into("<Q", ns.ctx, 65648, 1)
    verify(ns, 90, (P, 0o400), b"alpha", inode=2, mode=0o400)
    verify(ns, 5, (5, BASE + 3952), b"", output=3952, data=stat(2, 0o400, 211))
    ns.verify(269, (CWD, P, 2), -13, b"alpha")
    ns.verify(269, (CWD, P, 2), 0, b"beta")
    for owner in range(8):
        bits = (owner << 6) | 0o1077
        verify(ns, 91, (5, bits), b"", inode=2, mode=bits)
        if owner & 2 == 0:
            ns.verify(76, (P, 2), -13, b"/alpha")
        for access, trunc, append, cloexec in itertools.product(range(3), (0, 512),
                                                               (0, 1024), (0, 524288)):
            flags = access | trunc | append | cloexec
            need = (4, 2, 6)[access] | (2 if trunc else 0)
            if need & owner != need:
                ns.verify(2, (P, TAG | flags, 0), -13, b"alpha")
                ns.verify(257, (MASK, P, flags, 0), -13, b"/alpha")
    for fd in (2, 3, 4, 6, 8, MASK):
        ns.verify(91, (fd, 0o600), -9)
        ns.verify(452, (fd, P, 0o600, 0x1000), -9, b"")
    for ptr in (0, BASE - 1, BASE + 4095, BASE + 4096, BASE + (1 << 32), MASK):
        ns.verify(90, (ptr, 0), -14)
        ns.verify(452, (0, ptr, 0o600, 1), -22)
    for bits in (0o2000, 0o4000, 0o6777):
        ns.verify(90, (P, bits), -95, b"alpha")
        ns.verify(91, (7, bits), -95)
        ns.verify(452, (0, P, bits, 0x1000), -95, b"")
    for pos in (70112 + 40, 70112 + 272, 70112 + 8992, 70112 + 9008, MODES + 1):
        ns.ctx[pos] ^= 255
        ns.verify(90, (P, 0o755), -5, b"beta")
        ns.verify(91, (7, 0o755), -5)
        ns.ctx[pos] ^= 255
    ns.ctx[MODES + 1] ^= 255
    ns.verify(4, (P, BASE + 64), -5, b"beta")
    ns.verify(5, (7, BASE + 64), -5, b"")
    sx.verify(ns, b"beta", CWD, 0, 0x7ff, sx.BUFFER, -5)
    ns.verify(2, (P, 0), -5, b"beta")
    ns.verify(76, (P, 17), -5, b"beta")
    return dict(frames=ns.calls, retained=truncate.host_checks(path, files=files))


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    name = b"alpha"
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        with open(name, "w+b", buffering=0) as file:
            fd = file.fileno()
            ident = os.fstat(fd).st_ino
            for mode in range(0o2000):
                for route in range(5):
                    nr, args, data = arguments(route, fd, mode, name)
                    host = [C.c_char_p(data) if arg == P else C.c_ulong(arg) for arg in args]
                    rc = linux.syscall(nr, *host)
                    st = os.fstat(fd)
                    require(rc == 0 and st.st_ino == ident and st.st_mode == 0o100000 | mode,
                            f"Linux mode {nr} {mode:o} errno {C.get_errno()}")
                    verify(ns, *arguments(route, 7, mode, name), inode=1, mode=st.st_mode & 0o1777)
            os.fchmod(fd, 0)
            require(os.pwrite(fd, b"test", 0) == 4 and os.pread(fd, 4, 0) == b"test",
                    "Linux retained descriptor rights")
            overrides = os.access(name, os.R_OK)
            for owner in range(8):
                mode = (owner << 6) | 0o077
                os.fchmod(fd, mode)
                verify(ns, 91, (7, mode), b"", inode=1, mode=mode)
                for access in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR):
                    need = (4, 2, 6)[access]
                    if overrides or owner & need == need:
                        continue
                    value = linux.syscall(2, C.c_char_p(name), access, 0)
                    require(value == -1 and C.get_errno() == 13, "Linux open permission")
                    ns.verify(2, (P, access, 0), -C.get_errno(), name)
        os.chdir("..")
    print(json.dumps(dict(frames=ns.calls, modes=5120, dac_override=overrides)))


def directory_workload():
    # The directory-only profile originally rejected chmod("alpha", 0777).
    code, expected, count = chmod.workload()
    changed = 2048 + 15 * 8
    require(struct.unpack_from("<q", expected, changed) == (-95,), "old chmod fixture drift")
    struct.pack_into("<q", expected, changed, 0)
    return code, expected, count


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"/alpha")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, absolute, empty = BASE, BASE + 8, BASE + 16, BASE + 5
    owned = 0x40004000
    code.extend(["movq 0x600000, %rax", "movq %rax, 0x40004000"])
    calls = [
        (2, (a, 2, 0), 0),
        (32, (0,), 1),
        (91 | TAG, (1 | TAG, TAG), 0),
        (332, (0, empty, 0x1000, 0x7ff, BASE + 31), 0),
        (2, (owned, 0, 0), -13),
        (257, (CWD, owned, 1, 0), -13),
        (5, (0, owned + 256), 0),
        (4, (owned, owned + 400), 0),
        (21, (a, 4), -13),
        (2, (a, 1, 0), -13),
        (76, (a, 1), -13),
        (17, (1, BASE + 304, 8, 0), 8),
        (18, (0, b, 4, 0), 4),
        (17, (1, BASE + 313, 8, 0), 8),
        (452, (0, empty, 0o400, 0x1000), 0),
        (5, (1, BASE + 331), 0),
        (257, (CWD, a, 0, 0), 2),
        (2, (a, 512, 0), -13),
        (2, (a, 2, 0), -13),
        (268, (MASK, absolute, 0o100), 0),
        (439, (2, empty, 1, 0x1000), 0),
        (4, (a, BASE + 505), 0),
        (6, (absolute, BASE + 655), 0),
        (90, (a, 0o600), 0),
        (452, (CWD, b, 0o277, 0x100), 0),
        (257, (CWD, b, 0, 0), -13),
        (257, (CWD, b, 1, 0), 3),
        (332, (CWD, b, 0, 0x7ff, BASE + 805), 0),
        (91, (3, 0o6777), -95),
        (91, (3, 0o600), 0),
        (262, (CWD, b, BASE + 1071, 0), 0),
        (3, (3,), 0),
        (91, (3, 0o700), -9),
        (452, (3, empty, 0o700, 0x1000), -9),
        (3, (2,), 0),
        (3, (1,), 0),
        (3, (0,), 0),
        (332, (CWD, a, 0, 0x7ff, BASE + 1241), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + i * 8
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[31:287] = sx.statx(1, 0o100000, 222)
    page[304:312] = b"Alpha\nAl"
    page[313:321] = b"betaa\nAl"
    page[331:475] = stat(1, 0o400, 222)
    page[505:649] = page[655:799] = stat(1, 0o100, 222)
    page[805:1061] = sx.statx(2, 0o100277, 205)
    page[1071:1215] = stat(2, 0o600, 205)
    page[1241:1497] = sx.statx(1, 0o100600, 222)
    code.extend(["movl $0x40004100, %esi", f"movl ${BASE + 1512:#x}, %edi",
                 "movl $36, %ecx", "rep movsq"])
    page[1512:1800] = stat(1, 0, 222) * 2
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
        prior = output / "directory"
        prior.mkdir()
        for image in ("guest.elf", "guest32.elf"):
            os.link(output / image, prior / image)

        def execute(board):
            items = {}
            for key, root, program in (("boards", output, workload),
                                       ("directory", prior, directory_workload)):
                code, expected, count = program()
                observed = guest.boot(root, board, wrapper, code)
                items[key] = check(observed, expected, count)
                require(guest.observe(root, board, wrapper) == observed, "saved replay differs")
            return board, items

        with ThreadPoolExecutor(max_workers=2) as pool:
            for board, items in pool.map(execute, ("pc", "q35")):
                for key, value in items.items():
                    result.setdefault(key, {})[board] = value
    (output / "file-modes-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
