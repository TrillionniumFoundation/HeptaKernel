#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check ownership admission on named, aliased, open and unlinked RAM objects."""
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
import test_disk_init_metadata_ops as metadata
import test_disk_init_futex_words as words
import test_disk_init_identity_controls as ids
import test_disk_init_hardlinks as links
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_chown import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
CHOWN, FCHOWN, LCHOWN, AT = 92, 93, 94, 260
EMPTY, NOFOLLOW, LOW = 0x1000, 0x100, 0xffffffff
DIRECT = {*ids.DIRECT, CHOWN, FCHOWN, LCHOWN, AT}
OPTIONS = ids.OPTIONS


def abi_checks(output, directory=None, metadata_object=None):
    inner = dict(metadata.INNER, file_fd=([7, 1], 1, 10, 4),
                 hardlink_lookup=([7, 7, 1, 2], 1, 10, 2))
    return metadata.abi_checks(output, directory, metadata_object, inner=inner, route=True,
                               seal_guard=True)


def arguments(nr, fd, ptr, uid, gid, flags):
    user, group = TAG | uid, TAG | gid
    if nr == AT:
        return TAG | fd, ptr, user, group, TAG | flags
    return (TAG | fd if nr == FCHOWN else ptr), user, group


def verify(ns, nr, uid, gid, rc, *, name=b"alpha", fd=CWD, flags=0, at=19, pointer=None):
    page = bytearray(frames.PAGE)
    if name is not None:
        page[at:at + len(name) + 1] = name + b"\0"
    require(len(page) == 4096, "page size")
    ptr = BASE + at if pointer is None else pointer
    args = arguments(nr, fd, ptr, uid, gid, flags)
    words.verify(ns, nr, args, rc, page, page)


def host_checks(library):
    ns = create.sx.namespace(library)
    values = (0, 1, 2, 65535, 1 << 31, LOW - 1, LOW)
    for uid, gid in itertools.product(values, repeat=2):
        rc = 0 if {uid, gid} <= {0, LOW} else -1
        for nr, name in itertools.product((CHOWN, LCHOWN), (
                b"alpha", b"/beta", b".", b"..", b"/", b"/.", b"/..", b"dir0", b"/dir7")):
            verify(ns, nr, uid, gid, rc, name=name)
        for nr in (CHOWN, LCHOWN, AT):
            verify(ns, nr, uid, gid, -2, name=b"missing")
            verify(ns, nr, uid, gid, -2, name=b"")
            verify(ns, nr, uid, gid, -95, name=b"dir0/child")
            verify(ns, nr, uid, gid, -36, name=b"a" * 32)
            verify(ns, nr, uid, gid, -14, at=4095, name=None)
        for fd in (5, 7, 8, CWD, LOW):
            valid = fd in (5, 7)
            verify(ns, FCHOWN, uid, gid, rc if valid else -9, fd=fd)
            for flags in (0, NOFOLLOW, EMPTY, EMPTY | NOFOLLOW):
                opened = rc if valid or fd == CWD else -9
                verify(ns, AT, uid, gid, opened if flags & EMPTY else -2,
                       name=b"", fd=fd, flags=flags, at=4095)
                verify(ns, AT, uid, gid, rc, name=b"/alpha", fd=fd, flags=flags)
                verify(ns, AT, uid, gid, rc if fd == CWD else -20 if valid else -9,
                       name=b"dir3", fd=fd, flags=flags)
    for i in range(0, 4091, 5):
        verify(ns, CHOWN, 0, LOW, 0, at=i)
    for ptr in (0, MASK, BASE - 1, BASE + 4096, BASE + (1 << 32)):
        for nr in (CHOWN, LCHOWN):
            verify(ns, nr, 1, 2, -14, pointer=ptr)
        for flags in (EMPTY, NOFOLLOW, 1, 0x200, 0x2000, LOW):
            verify(ns, AT, 1, 2, -14 if flags in (EMPTY, NOFOLLOW) else -22,
                   pointer=ptr, flags=flags, fd=5)
    ns.ctx[65600:65608] = struct.pack("<Q", 3)
    verify(ns, CHOWN, 0, 0, -5)
    verify(ns, LCHOWN, 1, 1, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    uid, gid = os.geteuid(), os.getegid()
    members = {*os.getgroups(), gid}
    alien = next(i for i in range(1, 65535) if i != uid and i not in members)
    users = {LOW: LOW, 0: uid, 1: alien}
    groups = {LOW: LOW, 0: gid, 1: alien}

    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.mkdir("dir0")
        fd = os.open("alpha", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            for user, group in itertools.product(users, groups):
                for nr, target, handle, flags in [
                        (CHOWN, b"alpha", CWD, 0), (CHOWN, b"dir0", CWD, 0),
                        (LCHOWN, b".", CWD, 0), (LCHOWN, b"dir0", CWD, 0),
                        (CHOWN, b"absent", CWD, 0), (LCHOWN, b"", CWD, 0),
                        (FCHOWN, b"", 7, 0), (FCHOWN, b"", LOW, 0),
                        *[(AT, name, dfd, flags)
                          for name, dfd, flags in itertools.product(
                              (None, b"", b"alpha", b"/alpha", b"dir0", b"gone"),
                              (7, CWD, LOW), (0, NOFOLLOW, EMPTY, EMPTY | NOFOLLOW, 1))]]:
                    host = fd if handle == 7 else handle
                    local = os.fsencode(root) + target if target == b"/alpha" else target
                    name = C.c_char_p(local)
                    pointer = C.cast(name, C.c_void_p).value or 0
                    args = arguments(nr, host, pointer, users[user], groups[group], flags)
                    rc = linux.syscall(nr, *map(C.c_ulong, args))
                    rc = -C.get_errno() if rc == -1 else rc
                    verify(ns, nr, user, group, rc, name=target, fd=handle, flags=flags,
                           pointer=0 if target is None else None)
            st = os.fstat(fd)
            require((st.st_uid, st.st_gid, st.st_mode & 0o777) == (uid, gid, 0o600),
                    "Linux ownership or mode changed")
        finally:
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/other"),
                      (32, b"."), (40, b"")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, fresh, empty = BASE, BASE + 8, BASE + 16, BASE + 40
    folder, root = BASE + 24, BASE + 32
    calls = [
        (CHOWN, (a, 0, LOW), 0), (LCHOWN, (a, 0, 1), -1),
        (FCHOWN, (0, LOW, LOW), -9), (AT, (CWD, root, LOW, 0, NOFOLLOW), 0),
        (AT, (CWD, empty, 0, 0, EMPTY), 0), (AT, (CWD, empty, 0, 0, 0), -2),
        (83, (folder, 0o755), 0), (LCHOWN, (folder, 0, LOW), 0),
        (AT, (LOW, folder, 1, LOW, 0), -1), (CHOWN, (fresh, 1, 1), -2),
        (2, (a, 2, 0), 0), (FCHOWN, (0, MASK, MASK), 0),
        (FCHOWN, (0, 1, 0), -1), (AT, (0, a, 0, 0, 0), -20),
        (AT, (0, empty, 0, 0, EMPTY | NOFOLLOW), 0),
        (AT, (0, 0, 0, 0, EMPTY), -14), (AT, (0, 0, 0, 0, 1), -22),
        (87, (b,), 0), (86, (a, fresh), 0),
        (AT | TAG, (CWD | TAG, fresh, TAG, TAG, NOFOLLOW | TAG), 0),
        (4, (a, BASE + 73), 0), (87, (a,), 0), (87, (fresh,), 0),
        (CHOWN, (fresh, 0, 0), -2), (FCHOWN, (0, 0, LOW), 0),
        (AT, (0, empty, 0, 1, EMPTY), -1), (5, (0, BASE + 231), 0),
        (3, (0,), 0), (FCHOWN, (0, 0, 0), -9),
    ]
    old = create.modes.stat(1, 0o600, 222)
    page[73:217] = links.twice(old)
    page[231:375] = create.lifetime.no_links(old)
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
    (output / "chown-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
