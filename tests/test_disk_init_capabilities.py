#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check Linux capability versioning and empty effective, permitted and inheritable sets."""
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
import test_disk_init_memfd_write as writes
import test_disk_init_futex_words as words
import test_disk_init_futex_vector as vectors
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_capabilities import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET = 125, 126
V1, V2, V3 = VERSIONS = (0x19980330, 0x20071026, 0x20080522)
HEADER, DATA = BASE + 15, BASE + 51
DIRECT = {*vectors.DIRECT, GET, SET}
OPTIONS = vectors.OPTIONS
abi_checks = writes.abi_checks


def verify(ns, nr, version, pid, rc, *, header=HEADER, data=DATA, payload=None):
    page = bytearray(frames.PAGE)
    h, d = header - BASE, data - BASE
    if 0 <= h <= 4092:
        struct.pack_into("<I", page, h, version)
    if 0 <= h <= 4088:
        struct.pack_into("<I", page, h + 4, pid & 0xffffffff)
    if payload is not None:
        page[d:d + len(payload)] = payload
    expected = bytearray(page)
    if 0 <= h <= 4092 and version not in VERSIONS:
        struct.pack_into("<I", expected, h, V3)
    if nr == GET and rc == 0 and data:
        size = 12 if version == V1 else 24
        expected[d:d + size] = bytes(size)
    words.verify(ns, nr, (header, data, MASK), rc, page, expected)


def host_checks(library):
    ns = create.sx.namespace(library)
    for version, pid in itertools.product((*VERSIONS, 0, 1, 0xffffffff),
                                          (-1, 0, 1, 2, 0x7fffffff)):
        known = version in VERSIONS
        current = pid in (0, 1)
        rc = -22 if pid < 0 or not known else 0 if current else -3
        setting = -22 if not known else 0 if current else -1
        verify(ns, GET, version, pid, rc)
        verify(ns, GET, version, pid, 0, data=0)
        verify(ns, SET, version, pid, setting, payload=bytes(24))
        verify(ns, SET, version, pid, setting or -14, data=0)
        for ptr in (0, MASK, BASE - 1, BASE + 4093):
            verify(ns, GET, version, pid, -14, header=ptr, data=0)
            verify(ns, SET, version, pid, -14, header=ptr)
    for version in VERSIONS:
        size = 12 if version == V1 else 24
        for ptr in range(BASE + 4068, BASE + 4096):
            rc = 0 if ptr + size <= BASE + 4096 else -14
            verify(ns, GET, version, 0, rc, data=ptr)
            verify(ns, SET, version, 1, rc, data=ptr,
                   payload=bytes(size) if rc == 0 else None)
            headrc = 0 if ptr <= BASE + 4088 else -14
            verify(ns, GET, version, 1, headrc, header=ptr)
            verify(ns, GET, version, 1, 0 if ptr <= BASE + 4092 else -14, header=ptr, data=0)
        for delta in range(-15, 16):
            verify(ns, GET, version, 0, 0, data=HEADER + delta)
        for field, bit in itertools.product(range(6), range(32)):
            info = bytearray(24)
            struct.pack_into("<I", info, field * 4, 1 << bit)
            denied = field < 3 or (size == 24 and bit <= 8)
            verify(ns, SET, version, 1, -1 if denied else 0, payload=info)
    for pos in range(0, 4089, 5):
        verify(ns, GET, 0, -1, 0, header=BASE + pos, data=0)
    return dict(frames=ns.calls)


def linux_child(path):
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux capability child")
        return
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(nr, header, data):
        result = linux.syscall(nr, header, data)
        return -C.get_errno() if result == -1 else result

    head = C.create_string_buffer(struct.pack("<Ii", V3, 0))
    before = C.create_string_buffer(24)
    require(raw(GET, C.byref(head), C.byref(before)) == 0 and before.raw == bytes(24),
            "Linux comparison expects a child with empty capability sets")
    for version, task, nr, null in itertools.product(
            (*VERSIONS, 0, 1, 0xffffffff), (0, 1, -1, 0x7fffffff), (GET, SET), (False, True)):
        actual = os.getpid() if task == 1 else task
        initial = struct.pack("<Ii", version, actual)
        header = C.create_string_buffer(b"prefix" + initial + b"tail", 18)
        payload = bytes(24) if nr == SET else b"\xa5" * 24
        data = C.create_string_buffer(b"abc" + payload + b"xyz", 30)
        rc = raw(nr, C.byref(header, 6), None if null else C.byref(data, 3))
        magic = version if version in VERSIONS else V3
        require(header.raw == b"prefix" + struct.pack("<Ii", magic, actual) + b"tail",
                "Linux capability version negotiation")
        if nr == GET and not null and rc == 0:
            size = 12 if version == V1 else 24
            expected = bytes(size) + payload[size:]
        else:
            expected = payload
        require(data.raw == b"abc" + expected + b"xyz", "Linux capability record bounds")
        verify(ns, nr, version, task, rc, data=0 if null else DATA,
               payload=None if null else payload)
    for version, field, bit in itertools.product(VERSIONS, range(3, 6), (9, 16, 31)):
        # Bits above Linux CAP_LAST_CAP are discarded at the ABI boundary.
        header = C.create_string_buffer(struct.pack("<Ii", version, 0))
        data = C.create_string_buffer(24)
        struct.pack_into("<I", data, field * 4, 1 << bit)
        rc = raw(SET, C.byref(header), C.byref(data))
        verify(ns, SET, version, 0, rc, payload=data.raw)
    after = C.create_string_buffer(24)
    require(raw(GET, C.byref(head), C.byref(after)) == 0 and after.raw == before.raw,
            "Linux capability state differs")
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    headers = ((0, 0), (V1, 1), (V2, 0), (V3, 1), (V3, 2), (V3, -1), (0, 1))
    records = [(9 + 8 * i, struct.pack("<Ii", v, pid)) for i, (v, pid) in enumerate(headers)]
    records.extend(((80, bytes(24)), (112, struct.pack("<3Q", 1, 0, 0)),
                    (144, struct.pack("<3Q", 0, 0, 512)), (176, struct.pack("<3Q", 0, 0, 256))))
    for off, data in records:
        page[off:off + len(data)] = data
        for j in range(0, len(data), 8):
            value = int.from_bytes(data[j:j + 8], "little")
            code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off + j:#x}"])
    unknown, a, b, c, missing, negative, probe = [BASE + 9 + i * 8 for i in range(7)]
    blank = BASE + 80
    calls = [
        (GET, (unknown, 0), 0),
        (GET, (unknown, BASE + 221), 0),
        (GET, (a, BASE + 253), 0),
        (GET, (b, BASE + 277), 0),
        (GET, (c, BASE + 4072), 0),
        (GET, (missing, BASE + 315), -3),
        (GET, (negative, BASE + 321), -22),
        (GET, (negative, 0), 0),
        (SET, (missing, blank), -1),
        (SET, (negative, 0), -1),
        (SET, (a, blank), 0),
        (SET, (b, BASE + 112), -1),
        (SET, (c, BASE + 144), 0),
        (SET, (c, BASE + 176), -1),
        (SET, (probe, blank), -22),
        (SET, (probe, blank), 0),
        (GET, (0, 0), -14),
        (GET, (c, BASE + 4073), -14),
        (GET, (c, BASE + 337), 0),
        (GET, (a, a), 0),
    ]
    for off in (9, 57):
        struct.pack_into("<I", page, off, V3)
    for off, size in ((221, 24), (253, 12), (277, 24), (4072, 24), (337, 24), (17, 12)):
        page[off:off + size] = bytes(size)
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
    (output / "capabilities-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
