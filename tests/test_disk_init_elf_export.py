# SPDX-License-Identifier: GPL-2.0-only
"""Compare HIA exports with accepted disk-init ET_REL objects."""
import argparse
import ctypes as C
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_elf_export as exports
from disk_init_boot_observe import require


def corrupt(raw, offset):
    return raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset+1:]


def exercise(writer, raw, named, symbol):
    require(all(exports.emit(writer, raw, symbol, fill) == named for fill in (0xaa, 0x55)),
            "changed export bytes")
    label = symbol.encode()
    bound = len(raw)+64
    guard = b"\x4b"*(bound+1)
    checks = 0

    def refuse(data, name=label, capacity=bound):
        nonlocal checks
        out = C.create_string_buffer(guard, len(guard))
        result = writer(data, len(data), name, len(name), out, capacity)
        require(result == -22 and out.raw == guard, "malformed export input accepted or output touched")
        checks += 1

    for name in (b"", b"native_", b"xative_x", b"native_x/", b"native_x\0", b"native_A", b"native_" + b"a"*57):
        refuse(raw, name)
    refuse(raw, capacity=bound-1)
    refuse(raw, capacity=bound+1)
    refuse(raw[:655], capacity=719)
    refuse(raw[:-1], capacity=bound-1)
    for good in ("native_x", "native_" + "9"*56):
        emitted = exports.emit(writer, raw, good, 0xcc)
        exports.verify_pair(raw, emitted, good)
    end = 64 + exports.verify_pair(raw, named, symbol)["text_bytes"]
    for n in (*range(0, 64, 4), *range(end, (end+7) & ~7), *range((end+7) & ~7, len(raw), 4)):
        refuse(corrupt(raw, n))
    for n in (0, 16, 40, 60, 64, end-1, (end+7) & ~7, len(named)-385, len(named)-384, len(named)-1):
        try:
            exports.verify_pair(raw, corrupt(named, n), symbol)
        except ValueError:
            checks += 1
        else:
            raise AssertionError("corrupt alias accepted")
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--image", type=Path, action="append", required=True)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        writer = exports.compile_writer(Path(tmp), args.disjoint_compiler)
        for image in args.image:
            inventory = exports.inventory(image)
            checks = 0
            for stem, entry in inventory.items():
                raw = (image / (stem + ".raw.o")).read_bytes()
                named = (image / (stem + ".o")).read_bytes()
                checks += exercise(writer, raw, named, entry["symbol"])
            print(json.dumps(dict(status="PASS", image=str(image), aliases=len(inventory), rejections=checks)))


if __name__ == "__main__":
    main()
