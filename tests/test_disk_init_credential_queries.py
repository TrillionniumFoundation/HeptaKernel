#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the complete usercopy -> VM -> VFS frame route on the host."""
import argparse
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_disk_init_credential_queries as builder

BASE, MASK = 0x600000, (1 << 64) - 1
SAVED = 65600 + 13536
CANARY = bytes(range(64))
PAGE = b"\xa5" * 4096
CONTEXT = bytes(122880)


def registers(number, args):
    frame = [0x12340000 + i for i in range(20)]
    frame[14] = number
    frame[9:12] = args
    frame[12] = frame[15] = 0x40000110
    frame[4] = frame[17] = 0x202
    frame[16], frame[18], frame[19] = 67, 0x40002ff0, 59
    return frame


def invoke(fn, frame, context=CONTEXT, sizes=(160, 4096, 122880)):
    roots = [struct.pack("<20Q", *frame), PAGE, context]
    buffers = [C.create_string_buffer(CANARY + root + CANARY, 128 + len(root))
               for root in roots]
    args = [arg for buf, length in zip(buffers, sizes) for arg in (C.byref(buf, 64), length)]
    status = fn(*args)
    result = []
    for buf in buffers:
        data = buf.raw
        builder.require(data[:64] == data[-64:] == CANARY, "overrun")
        result.append(data[64:-64])
    return status, *result


def expect(fn, number, args, result, page=PAGE):
    frame = registers(number, args)
    status, raw, user, context = invoke(fn, frame)
    source = [14, 13, 8, 9, 10, 11, 7, 6, 5, 3, 2, 1, 0, 12, 4, 18]
    expected = bytearray(CONTEXT)
    struct.pack_into("<18Q", expected, SAVED, *(frame[i] for i in source), 1, result & MASK)
    frame[14] = result & MASK
    builder.require(status == 0 and raw == struct.pack("<20Q", *frame)
                    and page == user and expected == context,
                    f"mismatch syscall {number} {args}, expected {result}")


def linux_order():
    # Exercise the host's actual fault ordering with one NULL and two valid
    # destinations. Host credential values need not match the initial guest.
    libc = C.CDLL(None, use_errno=True)
    for nr, values in [(118, os.getresuid()), (120, os.getresgid())]:
        for fault in range(4):
            outputs = [C.c_uint(value ^ 0xffffffff) for value in values]
            args = [C.byref(out) if idx != fault else None for idx, out in enumerate(outputs)]
            C.set_errno(0)
            result = libc.syscall(nr, *args)
            builder.require((result, C.get_errno()) == ((0, 0) if fault == 3 else (-1, 14)),
                            "unexpected host syscall result")
            for idx, output in enumerate(outputs):
                wanted = values[idx] if idx < fault else values[idx] ^ 0xffffffff
                builder.require(output.value == wanted, "host store order")
    return 8


def exercise(path):
    fn = C.CDLL(str(path.resolve())).native_disk_init_usercopy_frame
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    addresses = [0, BASE - 1, BASE, BASE + 1, BASE + 3, BASE + 4092,
                 BASE + 4093, BASE + 4095, BASE + (1 << 32), MASK]
    totals = [0] * 4
    for nr in (118, 120, (1 << 63) | 118, (1 << 32) | 120):
        for args in itertools.product(addresses, repeat=3):
            page = bytearray(PAGE)
            stores = 0
            for pointer in args:
                if not BASE <= pointer <= BASE + 4092:
                    break
                at = pointer - BASE
                page[at:at + 4] = bytes(4)
                stores += 1
            totals[stores] += 1
            expect(fn, nr, args, 0 if stores == 3 else -14, page)
    for nr in (115, (0xffffffff << 32) | 115):
        for size in (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 32, MASK):
            expect(fn, nr, (size, MASK, BASE), -22 if size & (1 << 31) else 0)
    for nr in (39, 102, 104, 107, 108, 110, 186):
        expect(fn, nr, (MASK, BASE, BASE), int(nr in (39, 186)))
    for i, size in enumerate((160, 4096, 122880)):
        for delta in (-1, 1):
            sizes = [160, 4096, 122880]
            sizes[i] = size + delta
            frame = registers(118, (BASE, BASE, BASE))
            rc, raw, user, ctx = invoke(fn, frame, sizes=sizes)
            builder.require(rc != 0 and raw == struct.pack("<20Q", *frame)
                            and user == PAGE and ctx == CONTEXT, "shape accepted")
    for at in range(79280, 79312, 8):
        stopped = bytearray(CONTEXT)
        stopped[at] = 1
        frame = registers(120, (BASE, BASE, BASE))
        rc, raw, user, ctx = invoke(fn, frame, bytes(stopped))
        builder.require(rc == 17 and raw == struct.pack("<20Q", *frame)
                        and user == PAGE and ctx == stopped, "stopped task effects")
    return dict(triples_by_completed_stores=totals, groups=14, identities=7,
                shape_refusals=6, stopped_refusals=4, host_linux_order=linux_order())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = builder.build(args.compiler, args.output)
    report["checks"] = exercise(args.output / "providers.so")
    print(json.dumps(report, sort_keys=True))
