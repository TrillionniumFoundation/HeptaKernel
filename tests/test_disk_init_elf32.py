#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the native HIA ELF32 writer against saved Multiboot images."""
import argparse
import ctypes as C
import json
from pathlib import Path
from struct import unpack_from
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_elf32 as pack
from disk_init_boot_observe import require


def change(data, index):
    return data[:index] + bytes([data[index] ^ 1]) + data[index+1:]


def exercise(writer, image):
    raw = (image / "guest.elf").read_bytes()
    reference = (image / "guest32.elf").read_bytes()
    target = pack.emit(writer, raw, 0x97)
    require(reference == target == pack.emit(writer, raw, 0x2d), "saved ELF32 image differs")
    record = pack.verify_pair(raw, target)
    table, count = unpack_from("<Q12xH", raw, 40)
    symtab = table + 64*(count-3)
    start, size = unpack_from("<QQ", raw, symtab+24)
    high, = [i for i in range(start, start+size, 24) if unpack_from("<I", raw, i+12)[0]]
    high_name = start + size + unpack_from("<I", raw, high)[0]
    offsets = (0, 4, 5, 16, 18, 20, 24, 28, 32, 36, 40, 44, 48, 52, 54, 56, 58, 60, 62,
               64, 68, 72, 76, 80, 88, 112, 120, 124, 128, 136, 144, 172, 4096, 4100, 4104,
               table+12, table+28, symtab+4, symtab+24, symtab+32, symtab+40, symtab+48,
               symtab+56, symtab+68, symtab+88, symtab+132, symtab+152, start+20,
               high+4, high+8, high+12, high+16, high_name, high_name+10)
    sentinel = b"\x65" * len(raw)
    out = C.create_string_buffer(sentinel, len(raw))
    for offset in offsets:
        mutated = change(raw, offset)
        require(writer(mutated, len(raw), out, len(raw)) == -22 and out.raw == sentinel,
                f"invalid ELF64 input accepted or output changed at {offset:#x}")
    for size_in, size_out in ((0, 0), (176, 176), (len(raw)-1, len(raw)-1), (len(raw), len(raw)-1)):
        require(writer(raw, size_in, out, size_out) == -22 and out.raw == sentinel,
                "invalid buffer geometry")
    compact, = unpack_from("<I", target, 32)
    damaged = (0, 4, 18, 24, 32, 52, 88, 120, 4096, 4112, start-1, start+4,
               start + size//24*16, compact, compact+48, len(target)-1)
    for offset in damaged:
        try:
            pack.verify_pair(raw, change(target, offset))
        except ValueError:
            continue
        raise AssertionError(f"altered ELF32 output accepted at {offset:#x}")
    return dict(record, input_refusals=len(offsets)+4, output_refusals=len(damaged))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--image", action="append", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hia-elf32-") as tmp:
        writer = pack.compile_writer(Path(tmp), args.disjoint_compiler)
        print(json.dumps(dict(status="PASS", images=[exercise(writer, image) for image in args.image]),
                         sort_keys=True))
