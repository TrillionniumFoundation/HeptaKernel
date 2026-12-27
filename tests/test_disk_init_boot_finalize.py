#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare HIA record resolution with saved full system links."""
import argparse
import ctypes as C
import json
from pathlib import Path
from struct import unpack_from
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_boot_finalize as final
from disk_init_boot_observe import require


def flip(data, index, bit=1):
    return data[:index] + bytes([data[index] ^ bit]) + data[index+1:]


def exercise(writer, folder):
    blank = (folder / "boot-record-layout.elf").read_bytes()
    obj = (folder / "runtime.o").read_bytes()
    target = (folder / "guest.elf").read_bytes()
    payload = final.layout.inputs(folder)
    require(target == final.emit(writer, blank, obj, 0xa5) == final.emit(writer, blank, obj, 0x37),
            "final image differs from the reference")
    result = final.verify_pair(blank, obj, target, payload)
    guard = b"\x59"*(len(blank)+1)
    out = C.create_string_buffer(guard, len(guard))
    checks = 0

    def refuse(image, runtime, capacity):
        nonlocal checks
        length = writer(image, len(image), runtime, len(runtime), out, capacity)
        require(length == -22 and out.raw == guard, "invalid layout accepted or output changed")
        checks += 1

    refuse(blank, obj, len(blank)-1)
    refuse(blank, obj, len(blank)+1)
    refuse(blank[:-1], obj, len(blank)-1)
    refuse(blank, obj[:-1], len(blank))
    table, = unpack_from("<Q", blank, 40)
    areas = final.ranges(final.elf(blank))
    for at in (*range(0, 176, 4), *range(table, table+384, 4),
               *(at+i for at, _, size in areas for i in (0, size-1))):
        # A one-byte change to text length can fit in alignment padding.
        # Cross the 16-byte alignment boundary to require a different RO base.
        refuse(flip(blank, at, 16 if at == table+160 else 1), obj, len(blank))
    for at in (*range(0, 64, 4), *range(152968, 152968+384, 4),
               *range(143360, 143372, 4), *range(152840, 152904, 4)):
        refuse(blank, flip(obj, at), len(blank))
    for at in (0, 4112, table+160, len(target)-1, *(at+i for at, _, size in areas for i in (-1, 0, size-1, size))):
        try:
            final.verify_pair(blank, obj, flip(target, at), payload)
        except ValueError:
            checks += 1
        else:
            raise AssertionError("unexpected output changed at " + str(at))
    return dict(status="PASS", rejections=checks, **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--image", type=Path, action="append", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        writer = final.compile_writer(Path(tmp), args.disjoint_compiler)
        for folder in args.image:
            print(json.dumps(exercise(writer, folder), sort_keys=True))
